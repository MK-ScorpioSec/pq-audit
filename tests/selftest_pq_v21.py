#!/usr/bin/env python3
"""Self-test for certificate parsing, embedded-key scan, comment handling, language coverage and evidence metadata (stdlib only).
Usage: python3 tests/selftest_pq_v21.py [path/to/pq_audit.py]. Certificates are generated locally with openssl; unsupported algorithms are skipped."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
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


def worst(findings):
    order = ["BROKEN_NOW", "SNDL_VULNERABLE", "PQ_PARAM_BELOW_POLICY", "TRANSITION_REQUIRED", "PQ_HYBRID_MISSING", "PQ_SAFE"]
    risks = [f.get("risk") for f in findings if f.get("risk")]
    return next((r for r in order if r in risks), "NONE")


tmp = Path(tempfile.mkdtemp(prefix="pq_v21_test_"))
os.chmod(tmp, 0o700)
print("== certificates ==")
specs = {"rsa1024": (["-newkey", "rsa:1024"], "BROKEN_NOW"), "rsa2046": (["-newkey", "rsa:2046"], "BROKEN_NOW"),
         "rsa2048": (["-newkey", "rsa:2048"], "SNDL_VULNERABLE"), "rsa3072": (["-newkey", "rsa:3072"], "SNDL_VULNERABLE"),
         "p256": (["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"], "SNDL_VULNERABLE"),
         "ed25519": (["-newkey", "ed25519"], "SNDL_VULNERABLE"), "mldsa65": (["-newkey", "ML-DSA-65"], "PQ_SAFE")}
for cid, (args, expect) in specs.items():
    crt = tmp / f"{cid}.crt"
    r = subprocess.run(["openssl", "req", "-x509", *args, "-nodes", "-keyout", str(tmp / f"{cid}.key"), "-out", str(crt), "-subj", "/CN=test.invalid", "-days", "2"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  SKIP {cid}: local OpenSSL cannot generate it")
        continue
    f = m.audit_x509_cert(str(crt))
    check(f"certificate {cid} -> {expect}", worst(f) == expect, str(f[:1]))
    if cid == "rsa2046":
        check("non-standard RSA size is called out", any("non-standard" in (x.get("description") or "") for x in f))
f = m.audit_x509_cert(str(tmp / "rsa2048.crt")) if (tmp / "rsa2048.crt").exists() else []
check("cnsa2 profile notes RSA < 3072", not f or "3072" in str(m.audit_x509_cert(str(tmp / "rsa2048.crt"), "cnsa2")))

print("== embedded keys in binaries ==")
key = tmp / "b.key"
subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2046", "-out", str(key)], capture_output=True)
der = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], capture_output=True).stdout
blob = tmp / "blob.bin"
blob.write_bytes(b"\x00" * 64 + der + b"\x00" * 16 + bytes.fromhex("0609608648016503040402") + b"\x00" * 16)
f = m.audit_binary_crypto(str(blob))
check("embedded RSA key size recovered (2046 bits, non-standard, below minimum)", any(x.get("key_bits") == 2046 and x.get("risk") == "BROKEN_NOW" for x in f), str(f[:2]))
check("embedded ML-KEM-768 OID reported without a verdict", any("ML-KEM-768" in (x.get("description") or "") and "risk" not in x for x in f))
check("hashing a non-executable file gives no PQ_SAFE verdict", all(x.get("risk") != "PQ_SAFE" for x in m.audit_software_file(str(blob))))

print("== source patterns ==")
cases = {
    "a.py": ("# never use hashlib.md5(x)\nprint(1)\n", "NONE"),
    "b.py": ("h = hashlib.md5(x)\n", "BROKEN_NOW"),
    "c.js": ("const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", "SNDL_VULNERABLE"),
    "d.js": ("const s = crypto.createSign('RSA-SHA256');\n", "SNDL_VULNERABLE"),
    "e.js": ("crypto.createCipheriv('aes-128-gcm', k, iv);\n", "TRANSITION_REQUIRED"),
    "f.py": ("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", "SNDL_VULNERABLE"),
    "g.go": ("k, _ := rsa.GenerateKey(rand.Reader, 2048)\n", "SNDL_VULNERABLE"),
    "h.sh": ("openssl req -x509 -nodes -newkey rsa:2048 -keyout k -out c\n", "SNDL_VULNERABLE"),
    "i.sh": ("ssh-keygen -t rsa -b 2048 -f key\n", "SNDL_VULNERABLE"),
    "j.sh": ("password=\"$(openssl rand -base64 16)\"\n", "NONE"),
    "k.js": ("setTimeout(done, 500 + Math.random() * 1000);\n", "NONE"),
    "l.js": ("const sessionToken = Math.random().toString(36);\n", "BROKEN_NOW"),
    "m.py": ("key = RSA.generate(3072)\n", "SNDL_VULNERABLE"),
    "N.java": ("KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n", "SNDL_VULNERABLE"),
    "o.py": ("from Crypto.PublicKey import RSA\n", "SNDL_VULNERABLE"),
    "p.go": ("import (\n\t\"crypto/rsa\"\n)\n", "SNDL_VULNERABLE"),
    "q.json": ("{\"alg\": \"RS256\", \"kty\": \"RSA\"}\n", "SNDL_VULNERABLE"),
    "r.conf": ("ssl_ciphers HIGH:RC4:!aNULL;\n", "BROKEN_NOW"),
    "s.py": ("subprocess.run([\"openssl\", \"req\", \"-x509\", \"-newkey\", \"rsa:2048\", \"-nodes\"])\n", "SNDL_VULNERABLE"),
    "t.py": ("password = \"Sup3rS3cretValue\"\n", "BROKEN_NOW"),
    "u.py": ("password = \"changeme\"\n", "NONE"),
    "v.py": ("pat = 'password=\"([^\"]+)\"'\nmsg = 'password=\"{value}\"'\n", "NONE"),
}
for fn, (text, expect) in cases.items():
    p = tmp / fn
    p.write_text(text)
    got = worst(m.audit_code(str(p)))
    check(f"{fn}: {expect}", got == expect, f"got {got}")

print("== directory scans: skip rules are relative to the scanned root ==")
d1 = tmp / "tree1"; (d1 / "tests").mkdir(parents=True); (d1 / "tests" / "test_a.py").write_text('password = "MySecretPassword123"\nh = hashlib.md5(x)\n')
check("tests directory inside a scanned tree is skipped", worst(m.audit_code(str(d1))) == "NONE")
d2 = tmp / "tree2"; (d2 / "node_modules" / "m").mkdir(parents=True); (d2 / "node_modules" / "m" / "i.js").write_text("const token = Math.random();\n")
check("vendored code is skipped", worst(m.audit_code(str(d2))) == "NONE")
d3 = tmp / "tests"; d3.mkdir(); (d3 / "weak.py").write_text("h = hashlib.md5(x)\n")
check("a directory named tests is scanned when it is the target", worst(m.audit_code(str(d3))) == "BROKEN_NOW")
(tmp / "alg.js").write_text("crypto.createHash('whirlpool');\ncrypto.createHash('sha256');\n")
f = m.audit_algorithm_names(str(tmp / "alg.js"))
check("unrecognized algorithm names are reported, not dropped", len(f) == 1 and f[0]["algorithm"] == "whirlpool" and f[0]["classification"] == "UNRECOGNIZED", str(f))

print("== evidence metadata ==")
fs = [{"layer": "SYSTEM", "sub": "TLS-CERT", "host": "h:1", "risk": "SNDL_VULNERABLE"}, {"layer": "CODE", "file": str(tmp / "b.py"), "line": 1, "risk": "BROKEN_NOW"}]
scan_id = m.annotate_evidence(fs, "cnsa2")
check("every finding carries evidence fields", all({"evidence_source", "last_verified", "evidence_ref", "tool", "tool_version", "profile"} <= set(f["evidence"]) for f in fs))
check("file artifacts carry a SHA-256", len(fs[1]["evidence"].get("artifact_sha256", "")) == 64)
check("authentication findings are tagged TNFL", fs[0].get("quantum_threat") == "TNFL")
check("scan id is shared by the whole run", all(f["evidence"]["evidence_ref"].startswith(scan_id) for f in fs))
check("tool version is exposed", getattr(m, "TOOL_VERSION", "").startswith("2.1"))

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
