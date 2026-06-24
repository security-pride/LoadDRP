import ast

def get_function_arguments(func_def_node):
    """
    Extract all parameter names from a function definition, including positional arguments, *args, and **kwargs.

    Args:
        func_def_node (ast.FunctionDef): The AST node of the function definition.

    Returns:
        List[str]: A list of parameter names.
    """
    args_list = []

    # Positional or keyword arguments
    for arg in func_def_node.args.args:
        args_list.append(arg.arg)

    # Positional-only arguments (Python 3.8+)
    if hasattr(func_def_node.args, "posonlyargs"):
        for arg in func_def_node.args.posonlyargs:
            args_list.append(arg.arg)

    # Variable positional arguments (*args)
    if func_def_node.args.vararg:
        args_list.append(f"*{func_def_node.args.vararg.arg}")

    # Keyword-only arguments
    for arg in func_def_node.args.kwonlyargs:
        args_list.append(arg.arg)

    # Variable keyword arguments (**kwargs)
    if func_def_node.args.kwarg:
        args_list.append(f"**{func_def_node.args.kwarg.arg}")

    return args_list


def remove_indentation(source_code):
    """
    Adjust the indentation of the source code by removing the leading indentation equivalent
    to the first line's indentation, ensuring the code can be parsed by ast.parse().

    Args:
        source_code (str): The source code block.

    Returns:
        str: The dedented source code.
    """
    lines = source_code.split('\n')

    if not lines or not lines[0].strip():
        return source_code  # Return as-is if empty or only blank lines

    # Calculate indentation of the first line
    first_line_indent = len(lines[0]) - len(lines[0].lstrip())

    cleaned_lines = []
    for line in lines:
        if len(line) > first_line_indent:
            # Remove leading indentation equal to the first line's indent
            cleaned_lines.append(line[first_line_indent:])
        else:
            # If line's indent is less or equal to first line's indent, strip all leading whitespace
            cleaned_lines.append(line.lstrip())

    return '\n'.join(cleaned_lines)