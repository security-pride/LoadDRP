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

# 调用示例
# filter_and_save_paths('input_paths.txt', 'filtered_paths.txt')

if __name__ == "__main__":
    input_file = "new_result/LlamaFactory/final_result.txt"  # 输入文件路径
    output_file = "new_result/LlamaFactory/final_filtered_result.txt"  # 输出文件路径
    filter_and_save_paths(input_file, output_file)