import ast
from typing import Dict, List, Optional, Set
import importlib
import os

from sensitive_APIs import SENSITIVE_APIS


def read_file(file_path: str):
    """Read file content"""
    with open(file_path, 'r', encoding='utf-8') as file:
        return file.read()


class FunctionInfo:
    """
      - qualified_name: e.g. 'LegacyIndex.__init__' or 'RagRetriever.from_pretrained'
      - node: the original AST node (ast.FunctionDef)
      - calls: list of qualified names or best-effort names of the calls made within this function
    """

    def __init__(self, qualified_name: str, node: ast.FunctionDef) -> None:
        self.qname: str = qualified_name
        self.node: ast.FunctionDef = node
        self.calls: Set[str] = set()
        self.source_code: str = None
        self.doc = None

    def extract_function_code(self, code):
        if isinstance(self.node, ast.FunctionDef):
            start_line = self.node.lineno
            end_line = max(getattr(self.node, 'end_lineno', start_line), start_line)
            self.source_code = "\n".join(code.splitlines()[start_line - 1:end_line])
    def set_doc(self, doc):
        self.doc = doc


class TaintTracker(ast.NodeVisitor):
    def __init__(self):
        # Maps fully qualified function name to its FunctionInfo
        self.func_map: Dict[str, FunctionInfo] = {}
        self.class_map: List = []

        # For tracking the class & function nesting while we walk the tree
        self.class_stack: List[str] = []
        self.func_stack: List[str] = []

        # For tracking import aliases: e.g. if we see "import pickle as p", store p -> pickle
        # or from something import load => load -> pickle.load
        self.import_aliases: Dict[str, str] = {}

        self.sub_taint_chain = []
        self.current_unsafe_func = []
        self.visited = set()
        self.sensitive_functions = SENSITIVE_APIS
        self.ex_taintfunc: Dict[str, List] = {}

        self.current_file_path = None
        self.class_doc = {}
        self.imports = []
        self.taint_code_ast: Dict[str, ast.FunctionDef] = {}

    def track(self, file_path, add_sfunc=None):

        if add_sfunc is not None:
            self.ex_taintfunc.update(add_sfunc)

        self.current_file_path = file_path
        with open(file_path, "r", encoding="utf-8") as f:
            code = f.read()
        #self.code = code
        tree = ast.parse(code, mode="exec")
        self.visit(tree)
        new_func_map = {}
        for caller, func_info in self.func_map.items():
            if caller in self.class_map:
                caller = f"{caller}.__init__"
            new_call_names = set()
            for c in func_info.calls:
                if c in self.class_map:
                    new_call_names.add(f"{c}.__init__")
                else:
                    new_call_names.add(c)
            func_info.calls = new_call_names

            new_func_map[caller] = func_info

        self.func_map = new_func_map
        self.get_taint_chain()

    def visit_Import(self, node: ast.Import) -> None:
        """
        E.g.: import pickle
        We store "pickle" -> "pickle" or if alias used, "p" -> "pickle"
        """
        for alias in node.names:
            local_name = alias.asname if alias.asname else alias.name
            # e.g. import pickle => import_aliases["pickle"] = "pickle"
            self.import_aliases[local_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """
        E.g.: from pickle import load as myload
        We store "myload" -> "pickle.load"
        """
        if not node.module:
            # e.g. from . import something => skip
            return

        relative_module = node.module

        if node.level > 0:
            # If there is a level (e.g., ..models.whisper), calculate the relative path
            parent_dir = os.path.dirname(self.current_file_path)  # Parent directory of the current file
            relative_path = os.path.join(*['..'] * node.level, relative_module)
            absolute_target_path = os.path.abspath(os.path.join(self.current_file_path, relative_path))
            import_path = os.path.relpath(absolute_target_path, start='./')
            # import_path = os.path.join(os.path.join(parent_dir, relative_path))
            mapping = {import_path: relative_module}
            self.imports.append(mapping)
        else:
            relative_path = relative_module.replace('.', os.sep)
            dict = {relative_path: relative_module}
            self.imports.append(dict)

        for alias in node.names:
            local_name = alias.asname if alias.asname else alias.name
            full_name = f"{node.module}.{alias.name}"
            # E.g. "load" -> "pickle.load"
            self.import_aliases[local_name] = full_name
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.class_map.append(node.name)
        self.class_stack.append(node.name)
        docstring = ast.get_docstring(node)
        self.class_doc[node.name] = docstring

        self.generic_visit(node)
        self.class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """
        Build a qualified function name: e.g. "LegacyIndex.__init__"
        Then gather all call sites inside the function.
        """
        if self.class_stack:
            qname = f"{self.class_stack[-1]}.{node.name}"
        else:
            qname = node.name  # top-level function

        func_info = FunctionInfo(qname, node)
        #func_info.extract_function_code(self.code)
        docstring = ast.get_docstring(node)
        if docstring:
            func_info.set_doc(docstring)
        elif self.class_stack:
            func_info.set_doc(self.class_doc[self.class_stack[-1]])
        self.func_map[qname] = func_info

        # Remember we are inside this function
        self.func_stack.append(qname)
        self.generic_visit(node)
        self.func_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        """
        Then record that call in the current function's info.
        """
        caller_name = self.func_stack[-1] if self.func_stack else None
        callee_name = self._resolve_call_name(node.func)
        if callee_name is not None and callee_name == "super":
            callee_name = None

        if callee_name is not None and callee_name.startswith("cls"):
            cls_name = self.class_stack[-1]
            callee_name = callee_name.replace("cls", cls_name, 1)
            assert not callee_name.startswith("cls")

        if caller_name and callee_name:
            self.func_map[caller_name].calls.add(callee_name)

        self.generic_visit(node)

    def _resolve_call_name(self, func: ast.expr) -> Optional[str]:
        """
        Handles these patterns:
          - ast.Name(id='pickle') => might be "pickle" (or an import alias).
          - ast.Attribute(value=ast.Name(id='pickle'), attr='load') => "pickle.load"
          - ast.Attribute(value=ast.Name(id='self'), attr='whatever') => "ClassName.whatever"
          - ast.Attribute(value=ast.Name(id='super'), attr='whatever') => "super.whatever"
        """
        if isinstance(func, ast.Name):
            # e.g. "load(...)"
            # check if it's an import alias
            return self._expand_alias(func.id)

        elif isinstance(func, ast.Attribute):
            dotted_name = self._resolve_attr_chain(func)
            if dotted_name.startswith("self.") and self.class_stack:
                return dotted_name.replace("self.", f"{self.class_stack[-1]}.", 1)
            return dotted_name

        # Possibly other call types (lambda, etc.), ignore
        return None

    def _resolve_attr_chain(self, node: ast.Attribute) -> str:
        """
        Recursively build a dotted name from a chain of Attribute nodes, e.g.:
            ast.Attribute(
                value=ast.Name(id='pickle'),
                attr='load'
            ) => 'pickle.load'
        """
        parts: List[str] = []
        current: ast.expr = node

        # Climb up while we have an Attribute node
        while isinstance(current, (ast.Call, ast.Attribute)):
            if isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            elif isinstance(current, ast.Call):
                current = current.func

        # Now current may be an ast.Name
        if isinstance(current, ast.Name):
            parts.append(current.id)
        if isinstance(current, ast.Call) and isinstance(current.func, ast.Name):
            if current.func.id.startswith("super"):
                parts.append(current.func.id)
        # Reverse the collected attributes, because we built them from inside to out
        parts.reverse()

        # e.g. parts = ["pickle", "load"] => "pickle.load"
        # Expand alias for parts[0], if known
        if parts:
            parts[0] = self._expand_alias(parts[0])
        return ".".join(parts)

    def _expand_alias(self, name: str) -> str:
        """
        If 'name' is an import alias, expand it. E.g. if name='pkl' and we have pkl->pickle,
        we return 'pickle'. If name='pickle.load' is the stored alias, we return that, etc.
        Otherwise just return 'name'.
        """
        return self.import_aliases.get(name, name)

    def get_taint_chain(self):

        visited: Set[str] = set()
        stack: List[List[str]] = []

        for caller, func_info in self.func_map.items():

            # pass the visited func
            if caller in visited:
                continue

            stack = [[caller]]
            # print(f"loading {stack}")
            while stack:
                path = stack.pop()
                current = path[-1]

                visited.add(current)

                if current not in self.func_map:
                    continue

                for callee in self.func_map[current].calls:
                    if callee in path:
                        continue
                    if self.ex_taintfunc and callee in self.ex_taintfunc.keys():
                        # print(self.ex_taintfunc)
                        for ex_path in self.ex_taintfunc[callee]:
                            # ex_path.insert(0, f"\033[36m(ex)\033[0m{callee}")
                            # print(ex_path)
                            final_expath = " -> ".join([f"\033[36m(ex)\033[0m{callee}"] + ex_path)
                            self.deal_subchain(path, final_expath)
                        continue

                    # if sensetive
                    if callee in self.sensitive_functions:
                        self.deal_subchain(path, callee)
                        # Handle the case of non-sensitive functions
                    elif callee not in visited:
                        stack.append(path + [callee])
                    else:
                        chain_len = len(self.sub_taint_chain)
                        for i in range(0, chain_len):
                            unsafe_c = self.sub_taint_chain[i]
                            if callee == unsafe_c.split(" -> ")[0].strip():
                                self.deal_subchain(path, unsafe_c)

    def deal_subchain(self, path: List, callee: str):
        for i in range(len(path)):
            # Generate subchain from i to the end
            #self.taint_code[path[i]] = self.func_map[path[i]].source_code
            self.taint_code_ast[path[i]] = self.func_map[path[i]].node
            front_path = " -> ".join(path[i:])
            self.sub_taint_chain.append(f"{front_path} -> {callee}")

    def remove_subsequences(self):
        # Sort the chains by length, with longer chains first
        self.sub_taint_chain.sort(key=len, reverse=True)

        # Set to store chains that need to be removed
        to_remove = set()

        for i, chain_1 in enumerate(self.sub_taint_chain):
            if chain_1 in to_remove:
                continue  # Skip if this chain has already been marked for removal

            for j in range(i + 1, len(self.sub_taint_chain)):
                chain_2 = self.sub_taint_chain[j]
                if i != j and chain_1 == chain_2:
                    continue  # Skip if it's the same chain

                # Check if chain_2 is a subsequence of chain_1
                if self.is_subsequence(chain_2, chain_1):
                    # If chain_2 is a subsequence of chain_1, mark it for removal
                    to_remove.add(chain_2)

        # Remove all chains that are marked as subsequences
        self.sub_taint_chain = [chain for chain in self.sub_taint_chain if chain not in to_remove]


    def is_subsequence(self, smaller, larger):
        """
        Determine whether 'smaller' is a contiguous subsequence (subarray) of 'larger'.
        """
        if not smaller:
            return True  # An empty list is considered a subsequence of any list by default

        if len(smaller) > len(larger):
            return False

        for i in range(len(larger) - len(smaller) + 1):
            if larger[i:i + len(smaller)] == smaller:
                return True  # Found a matching contiguous subsequence
        return False
