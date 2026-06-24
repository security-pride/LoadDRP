import re
import os
import subprocess
from batch import get_taint_info
from anal_pysa import analyze_call_chains
from LLM_agent import chat_LLM, get_pysa_info
import argparse
import time
from llm_cost import LLM_COST, calculate_llm_cost



class Chain_info:
    def __init__(self, filepath):
        self.file_path: str = filepath
        self.chain: List[str] = []
        self.func_info: Dict[str, str] = {}
        self.taint_code: Dict[str, str] = {}

    def add_chain(self, chain):
        self.chain.append(chain)

    def add_func_info(self):
        pass


class Final_info:
    def __init__(self, filepath):
        self.file_path: str = filepath
        self.chain_info: List[F_chain] = []


class F_chain:
    def __init__(self, chain, para, signature):
        self.call_chain: str = chain
        self.taint_para = para
        self.for_pysa: str = signature

def extract_function_params(code: str):
    """Extract function parameters using regular expressions."""
    match = re.search(r'def\s+\w+\s*\((.*?)\)\s*:', code)
    if match:
        params = match.group(1)
        param_list = [param.strip() for param in params.split(',')]
        return param_list
    return []


def taint():
    # Parse the directory path from command-line arguments
    start_time = time.time() 
    parser = argparse.ArgumentParser(description="Perform taint analysis on the specified directory")
    parser.add_argument("directory", help="The directory path to be analyzed")
    args = parser.parse_args()

    directory = args.directory.strip()
    normalized_dir = os.path.basename(os.path.normpath(directory))
    result_dir = os.path.join("rce_data_result", normalized_dir)  # 嵌套子目录结构
    os.makedirs(result_dir, exist_ok=True)  # 自动创建子文件夹
    pysa_runs = os.path.join(result_dir, "./pysa-runs")  # 构建完整的输出文件路径

    result = get_taint_info(directory, result_dir)
    get_pysa_info(result, directory, result_dir)

    venv_bin_path = os.path.expanduser("~/pysa/tutorial/bin")
    # 调用虚拟环境中的 pyre
    pyre_path = os.path.join(venv_bin_path, "pyre")
    # 运行命令
    subprocess.run([pyre_path, "analyze", "--no-verify", "--save-results-to", pysa_runs])
    sapp_path = os.path.join(venv_bin_path, "sapp")
    # 定义数据库文件路径
    sapp_db_path = os.path.join(pysa_runs, "sapp.db")
    taint_output_path = os.path.join(pysa_runs, "taint-output.json")
    os.system(f"rm -rf {sapp_db_path}")  # 删除旧的数据库文件
    subprocess.run([
        sapp_path,
        "--database-name", sapp_db_path,
        "analyze",
        taint_output_path
    ])
    filtered_file = os.path.join(result_dir, "filtered_result.txt")
    analyze_call_chains(sapp_db_path, output_file=os.path.join(result_dir, "final_result.txt"), filtered_file = filtered_file)

    cost_path = os.path.join(result_dir, "./cost.txt")  # 构建完整的输出文件路径
    llm_total_cost = calculate_llm_cost()

    end_time = time.time()     # ⏱ 结束计时
    total_time = end_time - start_time

    with open(cost_path, 'w') as cost_file:
        cost_file.write(f"Total analysis time: {total_time:.2f} seconds\n")
        cost_file.write(f"LLM Calls           : {LLM_COST['calls']}\n")
        cost_file.write(f"Prompt Tokens       : {LLM_COST['prompt_tokens']}\n")
        cost_file.write(f"Completion Tokens   : {LLM_COST['completion_tokens']}\n")
        cost_file.write(f"Total Tokens        : {LLM_COST['total_tokens']}\n")
        cost_file.write(f"Estimated Cost (¥)  : {llm_total_cost:.4f}\n")


def remove_subchains(text: str) -> str:
    from collections import defaultdict

    lines = text.splitlines()
    output = []
    all_chain = []
    current_file = None
    file_blocks = defaultdict(list)

    # Step 1: Group chains by file path
    for line in lines:
        if line.startswith("File Path:"):
            current_file = line.strip()
            file_blocks[current_file] = []
        elif line.strip().startswith("---") and current_file:
            file_blocks[current_file].append(line.strip())
            all_chain.append(line.strip())
        elif current_file:
            file_blocks[current_file].append(line.strip())
        else:
            output.append(line.strip())  # Preserve non-chain content before any file path

    result_lines = []
    all_chain_parts = [(chain, chain.replace('---', '').strip().split('->')) for chain in all_chain]

    # Step 2: For each file block, remove subchains (supports cross-block matching)
    for file_path, block_lines in file_blocks.items():
        callchains = [line for line in block_lines if line.startswith('---')]
        others = [line for line in block_lines if not line.startswith('---')]

        chain_parts = [(chain, chain.replace('---', '').strip().split('->')) for chain in callchains]
        filtered = []

        for i, (chain_i, parts_i) in enumerate(chain_parts):
            parts_i = [p.strip() for p in parts_i]
            is_subchain = False
            for j, (chain_j, parts_j) in enumerate(all_chain_parts):
                if chain_i == chain_j or len(parts_i) > len(parts_j):
                    continue
                parts_j = [p.strip() for p in parts_j]
                for k in range(len(parts_j) - len(parts_i) + 1):
                    if parts_i[0] in parts_j[k]:  # Allow first element to be a substring
                        match = True
                        for offset in range(1, len(parts_i)):
                            if parts_j[k + offset] != parts_i[offset]:
                                match = False
                                break
                        if match:
                            is_subchain = True
                            break
                if is_subchain:
                    break
            if not is_subchain:
                filtered.append(chain_i)

        if filtered:
            result_lines.append(file_path)
            result_lines.extend(filtered)
            result_lines.append("")

    return "\n".join(output + result_lines)

if __name__ == "__main__":
    taint()