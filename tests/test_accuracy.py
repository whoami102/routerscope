"""Regressions modelled on a real report. All data here is simulated."""
import json
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from routerscope.core import audit
from routerscope.core.models import Gateway, NetworkInfo, Service
from routerscope.database import db
from routerscope.devices import scan
from routerscope.discovery import identity, infrastructure, services
from routerscope.intelligence import vulnerabilities as v
from routerscope.intelligence.applicability import assess, component
from routerscope.security import tls
from routerscope.utils.command import CommandError
from routerscope.wifi import survey

C54 = {"manufacturer": "TP-Link", "modelName": "Archer C54", "modelNumber": "1.0",
       "modelDescription": "AC1200 Dual Band Wi-Fi Router"}


def item(number, text, **extra):
    return {"id": f"CVE-0000-{number:04}", "text": text, "severity": "HIGH", "score": 8,
            "exploited": False, "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*",
                "versionEndExcluding": "99"}]}]}], **extra}


def verdict(entry, os_name="", how="affected", fixed=frozenset()):
    return assess(entry, "openssh", how, "banner", os_name, fixed)[0]


def test_client_cves_never_apply_to_the_server():
    client = item(1, "In ssh in OpenSSH before 10.1, a username can inject commands.")
    hostile = item(2, "A malicious SSH server can read memory of the client.")
    assert component(client["text"], "openssh") == component(hostile["text"], "openssh") == "client"
    assert verdict(client) == verdict(hostile) == "Not applicable"


def test_applicability_categories():
    server = item(1, "sshd in OpenSSH allows remote code execution.")
    assert assess(server, "openssh", "affected", "banner", "", frozenset())[:2] == (
        "Potentially applicable", "UNKNOWN")
    assert verdict(server, "Debian") == "Version match only"
    assert verdict(server, fixed=frozenset({server["id"]})) == "Patched locally"
    assert verdict(server, how="unknown") == "Insufficient evidence"
    assert verdict(item(2, "sshd fails when GSSAPI is enabled.")) == "Configuration-dependent"
    assert verdict(item(3, "sshd on FreeBSD has a flaw."), "Ubuntu") == "Not applicable"
    platform = item(4, "sshd flaw.", configurations=[{"operator": "AND", "nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:o:freebsd:freebsd:*"}]}]}])
    assert verdict(platform, "Ubuntu", "excluded") == "Not applicable"
    assert verdict(platform, "", "conditional") == "Configuration-dependent"


def test_identity_keeps_attributes_apart():
    archer = scan.Device("192.168.1.25", "02:00:00:00:00:25", "TP-Link", ports=[22, 80, 443])
    found = infrastructure.identify([archer], {"192.168.1.25": C54}, {}, [], "192.168.1.1", set())
    assert (found[0]["role"], found[0]["level"]) == ("Access point", "Probable")
    rows = {r[0]: r[1:3] for r in identity.attributes(archer, C54, [], "")}
    assert rows["Model"] == ["Archer C54", "Protocol-reported"]
    assert rows["Hardware revision"][0] == "1.0" and rows["Firmware"][0] == "unavailable"
    zte = scan.Device("192.168.1.1", vendor="zte corporation")
    rows = {r[0]: r[1:3] for r in identity.attributes(zte, {}, ["F680"], "")}
    assert rows["Model"] == ["F680", "Inference"] and rows["Manufacturer"][0] == "unavailable"
    assert identity.model_from_title("HTTP404") == identity.model_from_title("Login page") == ""


def test_device_history(tmp_path):
    path = tmp_path / "h.db"

    def session(devices):
        rows = db.device_changes("n", devices, path)
        db.save("n", {"device": {m or i: {"ip": i, "mac": m} for i, m in devices.items()}}, path)
        return {(r[0], r[1].split()[0]) for r in rows}

    a, b, c = "00:00:00:00:00:01", "00:00:00:00:00:02", "00:00:00:00:00:03"
    assert session({"10.0.0.2": a, "10.0.0.3": b}) == set()
    changes = session({"10.0.0.9": a, "10.0.0.3": c, "10.0.0.4": "02:00:00:00:00:09"})
    assert ("IP address changed", a) in changes and ("MAC address changed", "10.0.0.3") in changes
    assert ("Uncertain identity", "10.0.0.4") in changes
    assert ("Previously observed, not seen", "10.0.0.3") in changes
    session({"10.0.0.9": a})
    assert ("Likely offline", "10.0.0.3") in session({"10.0.0.9": a})


def _certificate(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "demo.lan")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1).not_valid_before(now)
            .not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256()))
    path = tmp_path / "c.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return path


def test_tls_details_and_legacy_fallback(monkeypatch, tmp_path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(_certificate(tmp_path))
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(conn, server_side=True):
                    pass
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    real, used = tls._handshake, []

    def legacy_only(host, port, timeout, ctx):
        used.append((ctx.verify_mode, bool(ctx.options & tls.LEGACY)))
        if not ctx.options & tls.LEGACY:
            raise ssl.SSLError("[SSL: UNSAFE_LEGACY_RENEGOTIATION_DISABLED]")
        return real(host, port, timeout, ctx)

    default = bool(ssl.create_default_context().options & tls.LEGACY)
    monkeypatch.setattr(tls, "_handshake", legacy_only)
    result = tls.inspect("127.0.0.1", server.getsockname()[1])
    server.close()
    assert result["Subject"] == "CN=demo.lan" and result["SHA-256"]
    assert result["Verification"].startswith("FAILED")  # self-signed, and said so
    if not default:
        assert result["Secure renegotiation"] == "not supported"
        assert (ssl.CERT_REQUIRED, True) in used  # legacy retry still verifies


def test_https_service_banner(tmp_path, monkeypatch):
    assert {443, 8443} <= services.TLS_PORTS and {443, 8443} <= services.WEB
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(_certificate(tmp_path))
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve():
        for _ in range(2):  # one state check, one TLS banner exchange
            try:
                conn, _ = server.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1024)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.55\r\n\r\n")
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.setattr(services, "WEB", {port})
    monkeypatch.setattr(services, "TLS_PORTS", {port})
    found = services.check("127.0.0.1", port)
    server.close()
    assert (found.state, found.product, found.version) == ("open", "lighttpd", "1.4.55")
    assert found.evidence == "Server: lighttpd/1.4.55"
    assert v.banner_cpe(found.product, found.version) == "cpe:2.3:a:lighttpd:lighttpd:1.4.55"


def test_report_counts_match(monkeypatch, tmp_path):
    def missing(*a, **k):
        raise CommandError("'x' is not installed")

    data = {"total": 2, "updated": "x", "items": [
        item(1, "sshd in OpenSSH has a flaw."), item(2, "In ssh in OpenSSH, a client flaw.")]}
    cache = tmp_path / "c.json"
    cache.write_text(json.dumps({"products": {"cpe:2.3:a:openbsd:openssh": data}}))
    original = v.match
    monkeypatch.setattr(audit.vulnerabilities, "match",
                        lambda c, path=cache, **k: original(c, path, **k))
    monkeypatch.setattr(audit.vulnerabilities, "installed_fixes", lambda p, version: frozenset())
    monkeypatch.setattr(audit.scan, "discover", lambda *a: [
        scan.Device("192.168.1.10"), scan.Device("192.168.1.25")])
    monkeypatch.setattr(audit.services, "analyse", lambda hosts: [
        Service("192.168.1.10", 22, "open", "SSH", "OpenSSH", "10.0p2"),
        Service("192.168.1.25", 22, "open", "SSH", "OpenSSH", "6.6.0")])
    for name in ("mdns", "ssdp"):
        monkeypatch.setattr(audit.announce, name, missing)
    monkeypatch.setattr(audit.wireless, "collect", missing)
    monkeypatch.setattr(audit.identify, "passive", lambda g: audit.identify.RouterReport())
    monkeypatch.setattr(audit.identify, "active", lambda *a: None)
    monkeypatch.setattr(audit.store, "DEFAULT", tmp_path / "h.db")
    record = audit.store.record
    monkeypatch.setattr(audit.store, "record", lambda *a: record(*a, tmp_path / "h.db"))
    monkeypatch.setattr(audit.settings, "PATH", tmp_path / "s.json")
    monkeypatch.setattr(survey, "FOLDER", tmp_path / "surveys")
    monkeypatch.setattr(audit.Path, "home", lambda: tmp_path)
    info = NetworkInfo(gateways=[Gateway("192.168.1.1", "eth0", None)])
    path, summary, found = audit.run_audit(info, ("192.168.1.0/24", "eth0", "192.168.1.2"))
    sections = json.loads(path.with_suffix(".json").read_text())["sections"]
    rows = sections["Security findings"][1:]
    assert len(rows) == len(found) and f"{len(found)} security and privacy" in summary
    for severity in audit.RANK:
        assert f"{sum(r[0] == severity for r in rows)} {severity.lower()}" in summary
    cves = sections["CVE applicability and evidence"][1:]
    ruled_out = sections["CVEs ruled out"][1:]
    everything = {r[0].split()[0] for r in cves} | {c for r in ruled_out for c in r[3].split(", ")}
    assert len(everything) == 2 and "2 unique CVE(s)" in summary
    server = next(r for r in cves if r[0].endswith("0001"))
    assert "192.168.1.10:22" in server[3] and "192.168.1.25:22" in server[3]
    assert not any(r[0].endswith("0002") for r in cves)
    assert any(r[0] == "Not applicable" and "0002" in r[3] for r in ruled_out)
    assert not any("0002" in f.evidence for f in found)
