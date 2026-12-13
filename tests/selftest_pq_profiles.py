#!/usr/bin/env python3
"""Self-test for the policy-profile, parameter-level and TLS key-exchange checks of pq_audit.py (stdlib only).
Usage: python3 tests/selftest_pq_profiles.py [path/to/pq_audit.py]
TLS checks use local openssl s_server instances bound to 127.0.0.1 only; they are skipped when the local OpenSSL has no PQ groups."""
import importlib.machinery
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "pq_audit.py"
spec = importlib.util.spec_from_loader("pq_audit_under_test", importlib.machinery.SourceFileLoader("pq_audit_under_test", str(target)))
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


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, secs=8):
    end = time.time() + secs
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


tmp = tempfile.mkdtemp(prefix="pq_profiles_test_")
os.chmod(tmp, 0o700)
key, crt = f"{tmp}/k.pem", f"{tmp}/c.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key,
                "-out", crt, "-subj", "/CN=localhost", "-days", "1"], check=True, capture_output=True)
procs = []


def server(groups):
    port = free_port()
    p = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", crt, "-key", key, "-tls1_3",
                          "-groups", groups, "-www"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    return port if wait_port(port) else None


print("== TLS PQ key exchange by group (local servers) ==")
try:
    hp = server("X25519MLKEM768")
    cp = server("X25519") if hp is not None else None
    if hp is None:
        print("  SKIP hybrid server could not start (local OpenSSL without X25519MLKEM768?)")
    else:
        f = m.audit_tls_pq_groups("127.0.0.1", hp, "general")
        check("hybrid server, general profile -> PQ_SAFE", f and f[0].get("risk") == "PQ_SAFE" and "X25519MLKEM768" in f[0]["description"], str(f))
        f = m.audit_tls_pq_groups("127.0.0.1", hp, "cnsa2")
        check("hybrid server, cnsa2 profile -> PQ_PARAM_BELOW_POLICY (expects MLKEM1024)", f and f[0].get("risk") == "PQ_PARAM_BELOW_POLICY", str(f))
    if cp is None:
        print("  SKIP classical-server check (needs a local OpenSSL with PQ groups)")
    else:
        f = m.audit_tls_pq_groups("127.0.0.1", cp, "general")
        check("classical-only server -> SNDL_VULNERABLE", f and f[0].get("risk") == "SNDL_VULNERABLE", str(f))
    closed = free_port()
    f = m.audit_tls_pq_groups("127.0.0.1", closed, "general")
    check("closed port -> inconclusive, no risk claimed", f and "risk" not in f[0] and "NOT be tested" in f[0]["description"], str(f))
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()

print("== parameter-level checks ==")
d = Path(tmp) / "src"
d.mkdir()
(d / "a.py").write_text("kem = 'ML-KEM-512'\nsig = 'ML-DSA-65'\nold = 'Kyber768'\nsign = 'Ed25519'\nfw = 'XMSSMT'\nx = 'HAWK-256'\nf = 'Falcon-512'\nok = 'ML-KEM-1024'\n")
g = m.audit_pq_params(str(d), "general")
cn = m.audit_pq_params(str(d), "cnsa2")
risks_g = {x["line"]: x["risk"] for x in g}
risks_c = {x["line"]: x["risk"] for x in cn}
check("general: ML-KEM-512 below policy", risks_g.get(1) == "PQ_PARAM_BELOW_POLICY", str(risks_g))
check("general: ML-DSA-65 accepted", 2 not in risks_g, str(risks_g))
check("general: Kyber768 flagged as pre-standard name", risks_g.get(3) == "TRANSITION_REQUIRED", str(risks_g))
check("general: Ed25519 not flagged by this check", 4 not in risks_g, str(risks_g))
check("general: HAWK flagged as withdrawn", risks_g.get(6) == "TRANSITION_REQUIRED", str(risks_g))
check("cnsa2: ML-DSA-65 below policy (needs 87)", risks_c.get(2) == "PQ_PARAM_BELOW_POLICY", str(risks_c))
check("cnsa2: Ed25519 not approved", risks_c.get(4) == "SNDL_VULNERABLE", str(risks_c))
check("cnsa2: XMSS^MT not allowed", risks_c.get(5) == "PQ_PARAM_BELOW_POLICY", str(risks_c))
check("cnsa2: Falcon not in Table I", risks_c.get(7) == "PQ_PARAM_BELOW_POLICY", str(risks_c))
check("ML-KEM-1024 never flagged", 8 not in risks_g and 8 not in risks_c)

print("== plan / guidance ==")
plan = m.build_remediation_plan(cn, "cnsa2")
check("plan carries the profile and 3 dated milestones", plan.get("profile") == "cnsa2" and len(plan["timeline"]) == 3, str(plan.get("timeline")))
check("plan lists agility checklist and vendor phases", len(plan["crypto_agility_checklist"]) >= 4 and len(plan["vendor_questionnaire_phases"]) == 5)
check("general profile has no CNSA dates", m.build_remediation_plan(g, "general")["timeline"] == [])
src = target.read_text()
check("old cipher-name based PQ check is gone", "TLS sin hybrid PQ" not in src)
check("RISK_PQ has the new level", "PQ_PARAM_BELOW_POLICY" in m.RISK_PQ)

import shutil
shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
