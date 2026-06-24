
import os
import re,ast,json
import subprocess
import argparse
from typing import Dict, List, Optional, Set
from batch import get_taint_info
from deal_response import extract_llm_output,extract_json_from_llm_output
from tool import get_function_arguments
from batch import Chain_info
from anal_pysa import analyze_call_chains

INPUT_TOKEN_PRICE = 2 / 1000000  # 2.5/MILLION
CACHED_INPUT_TOKEN_PRICE = 0.5 / 1000000
OUTPUT_TOKEN_PRICE = 8 / 1000000  # 10 MILLION

def load_env_file(env_path=None):
    env_path = env_path or os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")
    if not os.path.exists(env_path):
        return

    with open(env_path, "r", encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_env_file()
guiji_key = os.getenv("SILICONFLOW_API_KEY", "")

def make_prompt(code, doc, function_parameters=None):
    PROMPT = f"""
    You are a software security analyst. A LoadRCE vulnerability refers to a vulnerability that allows remote code execution by loading external data via model frameworks. Please determine whether the following function can be considered a source of LoadRCE based on the definition below:
    
    1. The function may be directly invoked by users to retrieve external data from either local or remote sources, including downloading pretrained models/datasets from model hubs or fetching data through APIs or databases.
    2. The function may internally invoke third-party library functions that perform download operations from hubs or retrieve information from remote web pages, such as `hf_hub_download` or `snapshot_download` from Hugging Face. Be accurate and avoid making assumptions.
    3. If the function involves interactions with untrusted remote data, and the returned data may affect subsequent behaviors (e.g., deserialization), it should be considered a potential source under the principle of defensive design.
    
    ### Suspicious Source Classification:
    1. **local_path**  
       - The function accepts a local path (e.g., `.h5`, `.bin`) and attempts to load model weights or data.
       - Example: `load_weights("weights.h5")` (Keras)
    
    2. **Model Loading**
       - The function supports loading model weights from remote repositories (e.g., Hugging Face Hub).
       - Example: `RagRetriever.from_pretrained("facebook/rag-sequence")`
    
    3. **Data Loading**
       - The function downloads datasets from remote servers (e.g., Hugging Face Datasets Hub), or fetches data from APIs/databases that may influence model behavior.
       - Example: `load_dataset("glue", "sst2")`, `VectorDB.query(...)`
    
    4. **Template Loading** 
       - The function loads or renders prompt templates from remote sources. Since prompts are usually provided externally, any template rendering counts.
       - Example: `AutoPrompt.from_hub(...)`, `ChatPromptBuilder.run(...)`, `jinja2_formatter`
    
    5. **Config dependent**
       - The function reads a remote or local config file (e.g., `config.json`) to decide what to download, e.g., auto-downloading Tokenizer/Config/Weights.
       - Example: `AutoModel.from_pretrained()` dynamically triggers downloads based on config.
    ---
    
    ### Function to Analyze
    Docstring:
    {doc}
    Parameters:
    {function_parameters if function_parameters else "None"}
    ```python
    {code}
    ```
    
    Your answer should be in the following JSON format:
    ```json
    {{
        "Function Name": "func",
        "Is Load4Shell Source": "Yes/No",
        "Reason": "Explain your reasoning",
    }}
    """
    return PROMPT


def chat_LLM(code, doc, function_parameters=None):
    import requests
    
    url = "https://api.siliconflow.cn/v1/chat/completions"
    prompt = make_prompt(code, doc, function_parameters)

    payload = {
        "model": "Pro/deepseek-ai/DeepSeek-V3",
        "messages": [
            {
                "role": "system",   
                "content": "You are a software security analysis expert. Load4Shell vulnerabilities refer to security risks that may be introduced when model frameworks load external data, where such data can be tampered with and subsequently influence system behavior. Please determine whether the following function can be considered a source of a Load4Shell vulnerability."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False,
        "max_tokens": 512,
        "enable_thinking": False,
        "thinking_budget": 4096,
        "min_p": 0.05,
        "stop": None,
        "temperature": 0.7,
        "top_p": 0.7,
        "top_k": 50,
        "frequency_penalty": 0.5,
        "n": 1,
        "response_format": {"type": "text"},
        "tools": [{
            "type": "function",
            "function": {
                "description": "<string>",
                "name": "<string>",
                "parameters": {},
                "strict": False
            }
        }]
    }

    headers = {
        "Authorization": f"Bearer {guiji_key}",
        "Content-Type": "application/json"
    }

    response = requests.post(url, json=payload, headers=headers)
    data = response.json()
    message = data['choices'][0]['message']['content']
    print(message)
    return message


def insert_pysa_rules(output_file, target_file="./sources_sinks.pysa", insert_after_line=214):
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


def get_pysa_info(result, directory):
    update_pyre_configuration(directory)
    normalized_dir = os.path.basename(os.path.normpath(directory))
    result_dir = os.path.join("new_result", normalized_dir)
    os.makedirs(result_dir, exist_ok=True)
    output_file = os.path.join(result_dir, "for_pysa.txt")

    pysa_info = []
    im = []  # For storing importlib.import and __import__ call chains

    with open("analysis_results.txt", "w", encoding="utf-8") as f:
        for r in result:
            visited = []
            relative_path = os.path.relpath(r.file_path, directory)
            module_path = os.path.splitext(relative_path.replace(os.path.sep, "."))[0]
            for c in r.chain:
                cleaned_chain = re.sub(r'\033\[\d{1,2}m', '', c)
                func = cleaned_chain.rstrip('\n').lstrip('-').split(' -> ')
                func = [re.sub(r'\(ex\)', '', item).strip() for item in func]
                print("--------------------------------------------------------------")
                print(r.file_path)
                print(c)
                print(f"Analyzing function: {func[0]}")

                for i in range(0, len(func) - 1):
                    func_name = func[i]
                    if func_name in visited:
                        break
                    if func_name in r.funclist:
                        print(r.funclist[func_name].doc)
                        if r.funclist[func_name].doc:
                            doc = r.funclist[func_name].doc
                        else:
                            doc = ""
                        code_ast = r.taint_code_ast[func[i]]
                        function_parameters = get_function_arguments(code_ast)
                        if not function_parameters:
                            continue
                        print(f"Function parameters: {function_parameters}")
                        code = ast.unparse(code_ast)
                        response_text = chat_LLM(code, doc, function_parameters)
                        json_data = extract_json_from_llm_output(response_text)

                        if json_data:
                            is_tainted = json_data.get("Is Load4Shell Source", "")
                            f.write(r.file_path)
                            f.write(f"Function: {func[i]}\n")
                            f.write(f"Docstring:\n{doc if doc else 'None'}\n")
                            f.write("\nResponse:\n")
                            f.write(response_text + "\n")
                            a1 = f"{module_path}.{func_name}"
                            a2 = ", ".join([f"{p}: TaintSource[UserControlled]" for p in function_parameters])
                            if is_tainted == "Yes":
                                function_signature = f"def {a1}({a2}): ..."
                                print(function_signature)
                                visited.append(func_name)
                                pysa_info.append(function_signature)
                                break
                    visited.append(func_name)

    with open(output_file, 'w') as file:
        for i in pysa_info:
            file.write(f"{i}\n")

    insert_pysa_rules(output_file)
    base_dir = os.path.dirname(os.path.abspath(__file__))
    # construct path to pysa/tutorial/bin from src/main.py
    venv_bin_path = os.path.abspath(os.path.join(base_dir, '..', 'pysa', 'tutorial', 'bin'))

    pyre_path = os.path.join(venv_bin_path, "pyre")
    subprocess.run([pyre_path, "analyze", "--no-verify", "--save-results-to", "./pysa-runs"])


if __name__ == "__main__":
    directory = input("Enter the directory path to process: ").strip()
    result = get_taint_info(directory)
    get_pysa_info(result, directory)
