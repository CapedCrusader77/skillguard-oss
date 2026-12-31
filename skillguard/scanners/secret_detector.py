import ast

from skillguard.scanners.python_scanner import BaseDetector


class SecretDetector(BaseDetector):
    """
    Detects secret access APIs: os.getenv and os.environ.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._flagged_lines = set()

    def _add_environ_finding(self, node: ast.AST):
        # Deduplicate os.environ findings per line to avoid noise
        if node.lineno in self._flagged_lines:
            return
        self._flagged_lines.add(node.lineno)
        self.report("SEC002", node, "os.environ detected")

    def visit_Call(self, node: ast.Call):
        if self.resolve_attribute(node.func) == "os.getenv":
            self.report("SEC001", node, "os.getenv detected")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if self.resolve_attribute(node) == "os.environ":
            self._add_environ_finding(node)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load) and self.resolve_name(node.id) == "os.environ":
            self._add_environ_finding(node)
        self.generic_visit(node)
