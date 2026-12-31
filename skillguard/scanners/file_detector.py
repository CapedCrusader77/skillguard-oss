import ast

from skillguard.scanners.python_scanner import BaseDetector

FILE_CALLS = {
    "open": ("FIL001", "open() detected"),
    "io.open": ("FIL001", "io.open detected"),
    "pathlib.Path": ("FIL002", "pathlib.Path detected"),
    "os.walk": ("FIL003", "os.walk detected"),
    "os.scandir": ("FIL003", "os.scandir detected"),
    "glob.glob": ("FIL004", "glob.glob detected"),
    "glob.iglob": ("FIL004", "glob.iglob detected"),
    "shutil.rmtree": ("FIL005", "shutil.rmtree deletes a directory tree"),
    "os.remove": ("FIL005", "os.remove deletes a file"),
    "os.unlink": ("FIL005", "os.unlink deletes a file"),
    "os.removedirs": ("FIL005", "os.removedirs deletes directories"),
    "pathlib.Path().unlink": ("FIL005", "Path.unlink deletes a file"),
}


class FileDetector(BaseDetector):
    """
    Detects filesystem APIs: opening, walking, matching, and deleting files.
    """
    def visit_Call(self, node: ast.Call):
        match = FILE_CALLS.get(self.resolve_attribute(node.func))
        if match:
            rule_id, message = match
            self.report(rule_id, node, message)
        self.generic_visit(node)
