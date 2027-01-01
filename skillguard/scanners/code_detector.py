import ast

from skillguard.scanners.python_scanner import BaseDetector

DYNAMIC_CODE = {"eval", "exec", "builtins.eval", "builtins.exec"}

UNSAFE_LOADERS = {
    "pickle.load", "pickle.loads", "pickle.Unpickler", "_pickle.loads", "cPickle.load", "cPickle.loads",
    "dill.load", "dill.loads", "cloudpickle.load", "cloudpickle.loads", "marshal.load", "marshal.loads",
    "shelve.open", "jsonpickle.decode", "yaml.unsafe_load", "yaml.unsafe_load_all",
}

_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


class CodeExecutionDetector(BaseDetector):
    """Detects eval/exec on dynamic input, unsafe deserialization, and dynamic imports."""

    def visit_Call(self, node: ast.Call):
        name = self.resolve_attribute(node.func)
        if name in DYNAMIC_CODE and node.args and not isinstance(node.args[0], ast.Constant):
            self.report("EXE001", node, f"{name.rpartition('.')[2]}() runs code built at runtime")
        elif name in UNSAFE_LOADERS:
            self.report("EXE002", node, f"{name} can execute code while loading data")
        elif name in {"yaml.load", "yaml.load_all"} and not self._has_safe_loader(node):
            self.report("EXE002", node, f"{name} without a safe loader can execute code while loading data")
        elif name in {"__import__", "importlib.import_module"} and node.args and not isinstance(node.args[0], ast.Constant):
            self.report("EXE003", node, f"{name} imports a module chosen at runtime")
        self.generic_visit(node)

    def _has_safe_loader(self, node: ast.Call) -> bool:
        loaders = [kw.value for kw in node.keywords if kw.arg == "Loader"] + list(node.args[1:2])
        return any(self.resolve_attribute(loader).rpartition(".")[2] in _SAFE_YAML_LOADERS for loader in loaders)
