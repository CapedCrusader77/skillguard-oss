import ast

from skillguard.scanners.python_scanner import BaseDetector

REQUESTS_CALLS = {
    "requests.get": "NET002",
    "requests.post": "NET001",
    "requests.put": "NET003",
    "requests.delete": "NET004",
    "requests.patch": "NET008",
    "requests.head": "NET008",
    "requests.request": "NET008",
    "requests.Session": "NET008",
    "requests.session": "NET008",
}

OTHER_CLIENTS = {
    "aiohttp.ClientSession", "aiohttp.request",
    "urllib3.PoolManager", "urllib3.request",
    "http.client.HTTPConnection", "http.client.HTTPSConnection",
    "websockets.connect", "websocket.create_connection", "websocket.WebSocketApp",
    "smtplib.SMTP", "smtplib.SMTP_SSL",
    "ftplib.FTP", "ftplib.FTP_TLS",
    "paramiko.SSHClient", "paramiko.Transport",
}

# Configuration and exception types that never open a connection.
_HTTPX_PASSIVE = {"Timeout", "Limits", "Headers", "URL", "QueryParams", "Cookies", "BasicAuth", "Response"}
_URLLIB_PASSIVE = ("urllib.parse", "urllib.error", "urllib.robotparser")
_SOCKET_PASSIVE = {"socket.gethostname", "socket.setdefaulttimeout", "socket.inet_aton", "socket.inet_ntoa",
                   "socket.inet_pton", "socket.inet_ntop", "socket.htons", "socket.ntohs", "socket.if_nameindex"}


class NetworkDetector(BaseDetector):
    """
    Detects outbound network requests and disabled certificate checks.
    """
    def visit_Call(self, node: ast.Call):
        name = self.resolve_attribute(node.func)

        if name in REQUESTS_CALLS:
            self.report(REQUESTS_CALLS[name], node, f"{name} detected")
        elif name in OTHER_CLIENTS:
            self.report("NET008", node, f"{name} detected")
        elif self._is_plain(name, "httpx") and not self._is_httpx_passive(name):
            self.report("NET005", node, f"httpx call detected: {name}")
        elif self._is_plain(name, "urllib") and not name.startswith(_URLLIB_PASSIVE):
            self.report("NET006", node, f"urllib call detected: {name}")
        elif self._is_plain(name, "socket") and name not in _SOCKET_PASSIVE:
            self.report("NET007", node, f"socket connection detected: {name}")

        if name.startswith(("requests.", "httpx.", "aiohttp.", "urllib3.")) or name.rpartition(".")[2] in {"get", "post", "put", "request", "ClientSession"}:
            for keyword in node.keywords:
                if keyword.arg in {"verify", "verify_ssl", "ssl"} and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                    self.report("NET009", node, f"TLS certificate checks disabled ({keyword.arg}=False)")
        if name == "ssl._create_unverified_context":
            self.report("NET009", node, "TLS certificate checks disabled (ssl._create_unverified_context)")

        self.generic_visit(node)

    @staticmethod
    def _is_plain(name: str, module: str) -> bool:
        # "httpx.Client().get" is a method on an already reported client.
        return (name == module or name.startswith(f"{module}.")) and "()" not in name

    @staticmethod
    def _is_httpx_passive(name: str) -> bool:
        attribute = name.rpartition(".")[2]
        return attribute in _HTTPX_PASSIVE or attribute.endswith(("Error", "Exception", "Timeout"))
