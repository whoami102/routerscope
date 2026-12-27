"""TCP port states and banner-based service evidence on private hosts."""
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

from routerscope.core.models import Service
from routerscope.router import probe

PORTS = {**probe.PORTS, 25: "SMTP", 139: "NetBIOS", 445: "SMB", 515: "LPD",
         554: "RTSP", 631: "IPP", 3389: "RDP", 5000: "HTTP/UPnP", 5900: "VNC",
         9100: "Raw printing"}
SPEAKS_FIRST = {21, 22, 23, 25, 5900}
WEB = {80, 443, 631, 5000, 8080, 8443}
TLS_PORTS = {443, 8443}
PATTERNS = (  # (regex, product); the version is what the service itself claims
    (r"SSH-[\d.]+-OpenSSH_([\w.]+)", "OpenSSH"),
    (r"SSH-[\d.]+-dropbear_([\w.]+)", "Dropbear"),
    (r"\(vsFTPd ([\d.]+)\)", "vsftpd"),
    (r"^Server:[ \t]*lighttpd/([\d.]+)", "lighttpd"),
    (r"^Server:[ \t]*nginx/([\d.]+)", "nginx"),
    (r"^Server:[ \t]*Apache/([\d.]+)", "Apache httpd"),
    (r"^Server:[ \t]*mini_httpd/([\d.]+)", "mini_httpd"),
)


def parse_banner(text: str) -> tuple[str, str]:
    for pattern, product in PATTERNS:
        if match := re.search(pattern, text, re.I | re.M):
            return product, match[1].rstrip(".")
    return "", ""


def _exchange(sock: socket.socket, host: str, port: int) -> str:
    if port in WEB:
        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    data = sock.recv(2048)
    text = data.decode("utf-8", "replace")
    return "".join(c for c in text if c.isprintable() or c == "\n").strip()[:600]


def banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Read a greeting, or the reply to one HTTP HEAD. Never logs in."""
    if port not in SPEAKS_FIRST | WEB:
        return ""
    try:
        with socket.create_connection((host, port), timeout) as sock:
            sock.settimeout(timeout)
            if port in TLS_PORTS:
                # Routers commonly use self-signed certificates and old TLS stacks.
                context = ssl._create_unverified_context()
                context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    return _exchange(tls, host, port)
            return _exchange(sock, host, port)
    except OSError:
        return ""


def check(host: str, port: int) -> Service:
    state = probe.port_state(host, port)
    if state != "open":
        return Service(host, port, state, PORTS.get(port, ""))
    text = banner(host, port)
    product, version = parse_banner(text)
    server = re.search(r"^Server:.*$", text, re.I | re.M)
    evidence = server[0] if server else text.split("\n")[0]
    return Service(host, port, state, PORTS.get(port, ""), product, version,
                   evidence[:160] or "TCP connection accepted; protocol not verified")


def analyse(hosts: list[str], ports=PORTS) -> list[Service]:
    targets = [(h, p) for h in hosts if probe.is_local(h) for p in ports]
    with ThreadPoolExecutor(24) as pool:
        return list(pool.map(lambda t: check(*t), targets))
