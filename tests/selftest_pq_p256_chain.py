#!/usr/bin/env python3
"""Self-test for the P-256 CA-in-chain check (Chrome distrust of P-256 CA keys, 2027-03-15). Stdlib only; certificates are generated locally with openssl.
Usage: python3 tests/selftest_pq_p256_chain.py [path/to/pq_audit.py]"""
import importlib.machinery
import importlib.util
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "pq_audit.py"
spec = importlib.util.spec_from_loader("pq_under_test", importlib.machinery.SourceFileLoader("pq_under_test", str(target)))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
passed = failed = 0


def check(name, cond, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS {name}")
    else:
        failed += 1
        print(f"  FAIL {name} {extra}")


tmp = Path(tempfile.mkdtemp(prefix="pq_p256_"))


def sh(*a, **kw):
    return subprocess.run(list(a), capture_output=True, cwd=tmp, timeout=30, **kw)


def key(name, kind):
    if kind == "p256":
        sh("openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", f"{name}.key")
    elif kind == "p384":
        sh("openssl", "ecparam", "-genkey", "-name", "secp384r1", "-noout", "-out", f"{name}.key")
    else:
        sh("openssl", "genrsa", "-out", f"{name}.key", "2048")


def make_chain(tag, root_kind, inter_kind, leaf_kind):
    """root -> intermediate -> leaf; returns (leaf.pem, inter.pem, root.pem) paths as strings."""
    for n, k in (("root", root_kind), ("inter", inter_kind), ("leaf", leaf_kind)):
        key(f"{tag}_{n}", k)
    sh("openssl", "req", "-x509", "-new", "-key", f"{tag}_root.key", "-subj", f"/CN={tag} Test Root", "-days", "2", "-out", f"{tag}_root.pem",
       "-addext", "basicConstraints=critical,CA:TRUE")
    sh("openssl", "req", "-new", "-key", f"{tag}_inter.key", "-subj", f"/CN={tag} Test Intermediate", "-out", f"{tag}_inter.csr")
    (tmp / "ca.ext").write_text("basicConstraints=critical,CA:TRUE\n")
    sh("openssl", "x509", "-req", "-in", f"{tag}_inter.csr", "-CA", f"{tag}_root.pem", "-CAkey", f"{tag}_root.key", "-CAcreateserial",
       "-days", "2", "-extfile", "ca.ext", "-out", f"{tag}_inter.pem")
    sh("openssl", "req", "-new", "-key", f"{tag}_leaf.key", "-subj", "/CN=localhost", "-out", f"{tag}_leaf.csr")
    sh("openssl", "x509", "-req", "-in", f"{tag}_leaf.csr", "-CA", f"{tag}_inter.pem", "-CAkey", f"{tag}_inter.key", "-CAcreateserial",
       "-days", "2", "-out", f"{tag}_leaf.pem")
    return [(tmp / f"{tag}_{n}.pem").read_text().strip() for n in ("leaf", "inter", "root")]


print("== classification of served chains ==")
a = make_chain("a", "p256", "p256", "rsa")
fa = m.classify_ca_chain_p256(a, "t:1")
check("two P-256 CA certificates -> two findings (depth 1 and 2)", sorted(f["chain_depth"] for f in fa) == [1, 2], str(fa))
check("finding names the date, layer/sub and subject", all("2027-03-15" in f["description"] and f["sub"] == "TLS-CHAIN" for f in fa) and "Test Intermediate" in fa[0]["ca_subject"], str(fa))
check("finding risk is TRANSITION_REQUIRED", all(f["risk"] == "TRANSITION_REQUIRED" for f in fa))

b = make_chain("b", "p384", "p384", "p256")
check("P-384 CA chain with a P-256 LEAF is not flagged (the leaf key is not the trigger)", m.classify_ca_chain_p256(b, "t:1") == [])

c = make_chain("c", "rsa", "rsa", "rsa")
check("all-RSA chain is not flagged", m.classify_ca_chain_p256(c, "t:1") == [])

d = make_chain("d", "p384", "p256", "rsa")
fd = m.classify_ca_chain_p256(d, "t:1")
check("P-256 intermediate under a P-384 root is flagged at depth 1 only", [f["chain_depth"] for f in fd] == [1], str(fd))
check("leaf-only chain and empty input give no findings", m.classify_ca_chain_p256(a[:1], "t:1") == [] and m.classify_ca_chain_p256([], "t:1") == [])
check("garbage PEM is ignored, not fatal", m.classify_ca_chain_p256(["x", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"], "t:1") == [])

print("== evidence tag ==")
fs = [dict(x) for x in fa]
m.annotate_evidence(fs, "general")
check("chain findings are tagged TNFL", all(f.get("quantum_threat") == "TNFL" for f in fs), str(fs[:1]))

print("== live handshake against a local server ==")
(tmp / "a_chain.pem").write_text(a[1] + "\n" + a[2] + "\n")
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", "a_leaf.pem", "-key", "a_leaf.key", "-cert_chain", "a_chain.pem", "-www"],
                       cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(30):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            break
        except OSError:
            time.sleep(0.2)
    pems = m._tls_served_chain_pems("127.0.0.1", port)
    if len(pems) < 2:
        print("  SKIP live handshake (local openssl s_server did not serve the chain)")
    else:
        live = m.audit_tls_chain_p256("127.0.0.1", port)
        check("served chain is read from the wire (3 certificates)", len(pems) == 3, str(len(pems)))
        check("live check flags both P-256 CA certificates", sorted(f["chain_depth"] for f in live) == [1, 2], str(live))
        full = m.audit_tls_cert("127.0.0.1", port)
        check("audit_tls_cert returns leaf findings plus chain findings", any(f.get("sub") == "TLS-CHAIN" for f in full) and any(f.get("sub") == "TLS-CERT" for f in full), str([f.get("sub") for f in full]))
finally:
    srv.terminate()
    srv.wait(timeout=5)

import shutil
shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
