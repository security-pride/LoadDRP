import os
import time
import re
import csv
import ast
import json
import subprocess

from typing import Dict, List, Optional, Set
from tainttracker import TaintTracker,FunctionInfo
from tool import get_function_arguments


class Chain_info:
    def __init__(self, filepath):
        self.file_path: str = filepath
        self.chain: List[str] = []
        self.taint_code_ast: Dict[str, ast.FunctionDef] = {}
        self.funclist: Dict[str, FunctionInfo] = {}

    def add_chain(self, chain):
        self.chain.append(chain)

    def add_func_info(self,func_info):
        self.funclist[func_info.qname] = func_info

def extract_chain_info(result: List[Chain_info]) -> List[Dict]:
    output = []
    first_call = []
    for entry in result:
        file_path = entry.file_path

        if entry.chain and len(entry.chain) > 0:
            follow = {}
            first_call = []
            for chain in entry.chain:
                func = chain.rstrip('\n').lstrip('-').split(' -> ')
                first_function = func[0]

                if first_function not in first_call:
                    first_call.append(first_function)  # Record the first-called function

                follow_chain = []
                follow_chain.extend(func[1:])

                if first_function in follow.keys():
                    follow[first_function].append(follow_chain)
                else:
                    follow[first_function] = [follow_chain]

        file_dict = {
            file_path: {
                "first_call": first_call,
                "chain": follow,
                "code_ast": entry.taint_code_ast,
            }
        }
        output.append(file_dict)

    return output


def cross_track(test_taint, result: List):
    add_func = {}
    add_code: Dict[str, str] = {}
    add_ast: Dict[str, ast.FunctionDef] = {}

    for file_dict in result:
        for path, file_data in file_dict.items():
            for import_item in test_taint.imports:
                first_key = next(iter(import_item))
                if first_key in path:
                    value = import_item[first_key]
                    for f in file_data['first_call']:
                        ex_data = {f"{value}.{f}": file_data['chain'][f]}
                        add_func.update(ex_data)
                        if f in file_data['code_ast']:
                            add_ast[f"{value}.{f}"] = file_data['code_ast'][f]
                        for fun in file_data['chain'][f]:
                            fun = [re.sub(r'\x1b\[[0-9;]*m|\(ex\)', '', item) for item in fun]
                            add_ast.update({key: file_data['code_ast'][key] for key in fun if key in file_data['code_ast']})

    return add_func, add_ast


def print_chain(taint, recursions: int, file_path):
    if (recursions == 0):
        taint.remove_subsequences()
        print(f"Taint Chain for {file_path}:")
        for chain in taint.sub_taint_chain:
            print(f"---{chain}")


def get_taint_info(directory) -> List[Chain_info]:
    normalized_dir = os.path.basename(os.path.normpath(directory))
    result_dir = os.path.join("new_result", normalized_dir)  # Nested subdirectory
    os.makedirs(result_dir, exist_ok=True)  # Create subfolder if not exists

    output_file = os.path.join(result_dir, "initial_chains.txt")
    output_file_csv = os.path.join(result_dir, "initial_chains.csv")

    recursions = 3
    extract_function = []
    result: List[Chain_info] = []
    add_func = {}
    add_code: Dict[str, str] = {}
    start_time = time.time()
    skip = ['/test/', '/tests/', '/example/', '/examples/', '/benchmarks/', '/benchmark/', '/scripts/', '/demo']

    while (recursions):
        result.clear()
        recursions = recursions - 1
        total_files = 0
        files_with_taint = 0

        for root, dirs, files in os.walk(directory):
            for file in files:
                if file.endswith(".py"):  # Only analyze Python files
                    file_path = os.path.join(root, file)
                    if any(x in file_path for x in skip):
                        continue
                    total_files += 1

                    try:
                        test_taint = TaintTracker()
                        test_taint.track(file_path)

                        add_func, add_ast = cross_track(test_taint, extract_function)

                        test_taint1 = TaintTracker()
                        test_taint1.track(file_path, add_sfunc=add_func)

                        if test_taint1.sub_taint_chain:
                            files_with_taint += 1
                            print_chain(test_taint1, recursions, file_path)

                        if test_taint1.sub_taint_chain:
                            taint_info = Chain_info(file_path)
                            for c in test_taint1.sub_taint_chain:
                                func = c.rstrip('\n').lstrip('-').split(' -> ')
                                for fun in func:
                                    if fun in test_taint1.func_map:
                                        taint_info.add_func_info(test_taint1.func_map[fun])
                            taint_info.taint_code_ast.update(test_taint1.taint_code_ast)
                            taint_info.taint_code_ast.update(add_ast)
                            for chain in test_taint1.sub_taint_chain:
                                taint_info.add_chain(chain)
                            result.append(taint_info)

                    except Exception as e:
                        print(f"\033[31mError analyzing {file_path}: {str(e)}\033[0m")

        extract_function = extract_chain_info(result=result)

    end_time = time.time()
    elapsed_time = end_time - start_time

    taint_ratio = files_with_taint / total_files * 100

    with open(output_file, 'w') as f:
        for r in result:
            f.write(f"\nFile Path: {r.file_path}\n")
            for c in r.chain:
                cleaned_chain = re.sub(r'\033\[\d{1,2}m', '', c)  # Remove ANSI colors
                f.write(f"---{cleaned_chain}\n")
        f.write(f"There are {files_with_taint} taint file(s) out of {total_files} total files\n")
        f.write(f"Taint Chain Found in {taint_ratio:.2f}% of Files.\n")
        f.write(f"Run-time: {elapsed_time:.4f} s")

    print(f"There are {files_with_taint} taint file(s) out of {total_files} total files")
    print(f"Taint Chain Found in {taint_ratio:.2f}% of Files.")
    print(f"Run-time: {elapsed_time:.4f} s")

    with open(output_file_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['File Path', 'Taint Chain Step'])

        for r in result:
            for c in r.chain:
                cleaned_chain = re.sub(r'\033\[\d{1,2}m', '', c)
                writer.writerow([r.file_path, cleaned_chain])

        writer.writerow([])
        writer.writerow([f'There are {files_with_taint} taint file(s) out of {total_files} total files'])
        writer.writerow([f'Taint Chain Found in {taint_ratio:.2f}% of Files.'])
        writer.writerow([f'Run-time: {elapsed_time:.4f} s'])

    return result


def insert_pysa_rules(output_file, target_file="./sources_sinks.pysa", insert_after_line=236):
    with open(output_file, "r", encoding="utf-8") as f:
        new_content = f.readlines()

    with open(target_file, "r", encoding="utf-8") as f:
        original_lines = f.readlines()

    updated_lines = original_lines[:insert_after_line] + new_content

    with open(target_file, "w", encoding="utf-8") as f:
        f.writelines(updated_lines)

    print(f"Content successfully inserted into {target_file} after line {insert_after_line}.")


def update_pyre_configuration(directory):
    pyre_config_path = ".pyre_configuration"

    if os.path.exists(pyre_config_path):
        with open(pyre_config_path, 'r') as f:
            pyre_config = json.load(f)

        pyre_config["source_directories"] = [directory]

        with open(pyre_config_path, 'w') as f:
            json.dump(pyre_config, f, indent=2)

        print(f"Updated .pyre_configuration with source_directories: {directory}")
    else:
        pyre_config = {
            "site_package_search_strategy": "pep561",
            "source_directories": [directory],
            "taint_models_path": ["."]
        }

        with open(pyre_config_path, 'w') as f:
            json.dump(pyre_config, f, indent=2)

        print(f"Created new .pyre_configuration with source_directories: {directory}")

def get_taint_info1(directory) -> List[Chain_info]:

    #print(output_file)
    normalized_dir = os.path.basename(os.path.normpath(directory))
    result_dir = os.path.join("new_result_NOLLM", normalized_dir) 
    os.makedirs(result_dir, exist_ok=True) 

    output_file = os.path.join(result_dir, "initial_chains.txt")
    output_file_csv = os.path.join(result_dir, "initial_chains.csv")

    recursions = 3
    extract_function = []
    result: List[Chain_info] = []
    add_func = {}
    add_code: Dict[str, str] = {}
    start_time = time.time()
    skip = ['/test/', '/tests/', '/example/', '/examples/', '/benchmarks/', '/benchmark/','/scripts/','/demo']

    while (recursions):

        result.clear()
        recursions = recursions - 1
        total_files = 0
        files_with_taint = 0

        for root, dirs, files in os.walk(directory):
            for file in files:
                if file.endswith(".py"): 
                    file_path = os.path.join(root, file)
                    if any(x in file_path for x in skip):
                        continue
                    total_files += 1

                    try:
                        # print(file_path)
                        test_taint = TaintTracker()
                        test_taint.track(file_path)
                        # print(test_taint.imports)

                        add_func, add_ast = cross_track(test_taint, extract_function)

                        test_taint1 = TaintTracker()
                        test_taint1.track(file_path, add_sfunc=add_func)

                        if test_taint1.sub_taint_chain:
                            files_with_taint += 1
                            print_chain(test_taint1, recursions, file_path)

                        if test_taint1.sub_taint_chain:
                            taint_info = Chain_info(file_path)
                            for c in test_taint1.sub_taint_chain:
                                func = c.rstrip('\n').lstrip('-').split(' -> ')
                                for fun in func:
                                    if fun in test_taint1.func_map:
                                        taint_info.add_func_info(test_taint1.func_map[fun])
                            #taint_info.taint_code.update(test_taint1.taint_code)
                            #taint_info.taint_code.update(add_code)
                            taint_info.taint_code_ast.update(test_taint1.taint_code_ast)
                            taint_info.taint_code_ast.update(add_ast)
                            for chain in test_taint1.sub_taint_chain:
                                taint_info.add_chain(chain)
                            result.append(taint_info)

                    except Exception as e:
                        #pass
                        print(f"\033[31mError analyzing {file_path}: {str(e)}\033[0m")

        extract_function = extract_chain_info(result=result)

    end_time = time.time()
    elapsed_time = end_time - start_time

    taint_ratio = files_with_taint / total_files * 100

    with open(output_file, 'w') as f:  
        for r in result:
            f.write(f"\nFile Path: {r.file_path}\n")
            for c in r.chain:
                cleaned_chain = re.sub(r'\033\[\d{1,2}m', '', c)
                f.write(f"---{cleaned_chain}\n")
        f.write(f"There are {files_with_taint} taint file out of {total_files} files in total\n")
        f.write(f"Taint Chain Found in {taint_ratio:.2f}% of Files.\n")
        f.write(f"run-time : {elapsed_time:.4f} s")

    print(f"There are {files_with_taint} taint file out of {total_files} files in total")
    print(f"Taint Chain Found in {taint_ratio:.2f}% of Files.")
    print(f"run-time : {elapsed_time:.4f} s")

    with open(output_file_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['File Path', 'Taint Chain Step'])  

        for r in result:
            for c in r.chain:
                cleaned_chain = re.sub(r'\033\[\d{1,2}m', '', c) 
                writer.writerow([r.file_path, cleaned_chain])

        writer.writerow([])
        writer.writerow([f'There are {files_with_taint} taint file out of {total_files} files in total'])
        writer.writerow([f'Taint Chain Found in {taint_ratio:.2f}% of Files.'])
        writer.writerow([f'Run-time: {elapsed_time:.4f} s'])

    return result


if __name__ == "__main__":
    venv_bin_path = os.path.expanduser("~/pysa/tutorial/bin")
    # pyre
    pyre_path = os.path.join(venv_bin_path, "pyre")
    # run
    subprocess.run([pyre_path, "analyze", "--no-verify", "--save-results-to", "./pysa-runs"])


