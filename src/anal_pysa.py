import sqlite3
from collections import defaultdict, deque
import os,subprocess,time,sys

def load_messages(cursor):
    id_to_callable = {}
    callable_to_id = {}
    sinks = set()
    sources = set()

    for row in cursor.execute("SELECT * FROM messages;"):
        id, content, kind = row
        if kind == "callable":
            id_to_callable[id] = content
            callable_to_id[content] = id
        elif kind == "sink_detail":
            sinks.add(content)
        elif kind == "source_detail":
            sources.add(content)

    return id_to_callable, callable_to_id, sinks, sources

def load_trace_frames(cursor):
    edges = defaultdict(list)
    reverse_edges = defaultdict(list)

    for row in cursor.execute("SELECT * FROM trace_frames;"):
        _, kind, caller_id, caller_port, callee_id, *_ = row
        if kind == "precondition":
            if caller_id == callee_id:
                continue
            elif callee_id in edges[caller_id]:
                continue
            else:
                edges[caller_id].append(callee_id)
                reverse_edges[callee_id].append(caller_id)

    return edges, reverse_edges

def deal_subchain(path, callee: str, id_to_callable):
    result = []
    for i in range(len(path)):
        fn_chain = [id_to_callable.get(i, f"<unknown:{i}>") for i in path[i:]]
        front_path = " -> ".join(fn_chain)
        result.append(f"{front_path} -> {callee}")
    return result

def extract_call_chains(source_id, sink_ids, edges, id_to_callable):
    stack = [[source_id]]
    visited = set()
    result = []
    while stack:
        path = stack.pop()
        current = path[-1]

        visited.add(current)
        if current not in edges:
            continue
        for callee in edges[current]:
            if callee in path:
                continue
            if callee in sink_ids:
                callee_name = id_to_callable.get(callee, f"<unknown:{callee}>")
                result.extend(deal_subchain(path, callee_name, id_to_callable))
            elif callee not in visited:
                stack.append(path + [callee])
            else:
                chain_len = len(result)
                for i in range(0, chain_len):
                    unsafe_c = result[i]
                    if callee == unsafe_c.split(" -> ")[0].strip():
                        result.extend(deal_subchain(path, unsafe_c, id_to_callable))

    source_name = id_to_callable.get(source_id, f"<unknown:{source_id}>")
    filtered_result = [chain for chain in result if chain.startswith(source_name + " -> ")]

    return filtered_result

def filter_and_save_paths(input_path, output_path):
    """
    读取路径文件，过滤掉被包含的子路径以及首尾函数相同的较短路径，并保存结果。
    """
    try:
        with open(input_path, 'r', encoding='utf-8') as f:
            # 预处理：去除前缀 "---" 并拆分为列表
            raw_lines = [line.strip().lstrip('-') for line in f if line.strip()]
            # 将路径转为列表，例如 ['funcA', 'funcB', 'funcC']
            paths = [line.split(' -> ') for line in raw_lines]

        # 核心逻辑：按长度降序排列，优先保留长路径
        paths.sort(key=len, reverse=True)
        
        filtered_paths = []

        for i, current in enumerate(paths):
            is_redundant = False
            str_current = " -> ".join(current)
            
            for j, other in enumerate(paths):
                if i == j:
                    continue
                
                str_other = " -> ".join(other)
                
                # 准则 1: 包含关系 (current 是 other 的子路径)
                if str_current in str_other:
                    is_redundant = True
                    break
                
                # 准则 2: 首尾函数相同
                if current[0] == other[0] and current[-1] == other[-1]:
                    # 如果当前路径比另一条短，或者是长度相同但排在后面，则视为冗余
                    if len(current) < len(other) or (len(current) == len(other) and i > j):
                        is_redundant = True
                        break
            
            if not is_redundant:
                filtered_paths.append(f"---{str_current}")

        # 将结果写入输出文件
        with open(output_path, 'w', encoding='utf-8') as f_out:
            f_out.write('\n'.join(filtered_paths) + '\n')
            
        print(f"处理完成！原始路径数: {len(paths)}，过滤后剩余: {len(filtered_paths)}")
        print(f"结果已保存至: {output_path}")

    except Exception as e:
        print(f"处理过程中出错: {e}")

def analyze_call_chains(db_path, output_file, filtered_file):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    id_to_callable = {}
    callable_to_id = {}

    # Step 1: Load messages
    id_to_callable, callable_to_id, sink_names, source_names = load_messages(cursor)

    # Step 2: Load trace frames
    edges, _ = load_trace_frames(cursor)
    print("finished loading trace frames")

    # Step 3: Map sink names to IDs
    source_ids = {callable_to_id[name] for name in source_names if name in callable_to_id}
    sink_ids = {callable_to_id[name] for name in sink_names if name in callable_to_id}
    print(f"Found {len(source_ids)} sources and {len(sink_ids)} sinks.")

    # Step 4: Find all paths from sources to sinks
    all_paths = []
    for source_id in source_ids:
        if source_id in edges:
            paths = extract_call_chains(source_id, sink_ids, edges, id_to_callable)
            print(paths)
            all_paths.extend(paths)
    print(f"Found {len(all_paths)} paths from sources to sinks.")

    with open(output_file, "w", encoding="utf-8") as f:
        for chain in all_paths:
            print(chain)   
            f.write("---")         
            f.write(chain + "\n")     

    filter_and_save_paths(output_file, filtered_file)
    print(f"Call chains have been saved to {output_file}")
    conn.close()

if __name__ == "__main__":
    analyze_call_chains("pysa-runs/sapp.db","test.txt")  
