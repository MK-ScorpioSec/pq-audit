#!/usr/bin/env python3
"""
pq_audit.py — Post-Quantum Holistic Security Audit

Policy profiles (--profile general|cnsa2), parameter-level checks and TLS PQ key-exchange detection by negotiated group.

Scope: cryptography + code + encryption + systems + dependencies + certificates.

Adaptive defense: not just isolated weak crypto detection, but end-to-end
robustness analysis against the post-quantum era (CRQC ~2030s).

Audit layers:
 1. CRYPTO   — cryptographic primitives in use (RSA/ECDSA/DH/hash/cipher)
 2. CODE     — source code using weak crypto (grep patterns in repos)
 3. SYSTEM   — SSH, TLS, PGP, x509 certs in infrastructure
 4. DEPS     — pip/npm/cargo deps with vulnerable crypto
 5. DOCKER   — images with weak crypto/binaries
 6. NETWORK  — weak protocols (FTP/Telnet/HTTP/SMBv1/LDAP/SNMPv1/etc)
 7. SOFTWARE — digital signatures in binaries/documents (.exe/.dll/.docm/.pdf)
 8. CLOUD    — IaC (Terraform/YAML/JSON) with weak crypto posture
 9. LINK     — phishing URLs + mail headers (SPF/DKIM/DMARC, DKIM-RSA-SHA1)
10. WEB3     — DeFi/blockchain off-chain components (ECDSA/secp256k1, JWT ES256K, CBOM)

Output: JSON report with PQC migration priority + incremental remediation plan.

Reference: CNSA 2.0 (US 2027 mandatory), NIST FIPS 203/204/205

Usage:
    python3 pq_audit.py --layer all --target /path/to/code
    python3 pq_audit.py --layer system --host example.com
    python3 pq_audit.py --layer deps --requirements requirements.txt
    python3 pq_audit.py --layer cert --file cert.pem
    python3 pq_audit.py --layer network --host 10.0.0.5
    python3 pq_audit.py --layer software --file sample.exe
    python3 pq_audit.py --layer cloud --target infra/terraform/
    python3 pq_audit.py --layer link --target https://suspicious.example
    python3 pq_audit.py --layer web3 --host defi-api.example.com
"""
import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


# ─── PQ Risk Levels ───────────────────────────────────────────────────────────
RISK_PQ = {
    "BROKEN_NOW": "Classically broken today (MD5/SHA-1/RSA<=1024). Fix immediately.",
    "SNDL_VULNERABLE": "Store-Now-Decrypt-Later: harvested today, decrypted with CRQC. High priority for long-lived data.",
    "TRANSITION_REQUIRED": "Secure today but vulnerable to CRQC ~2030s. Migrate medium-term.",
    "PQ_HYBRID_MISSING": "Uses NIST-safe algorithm but lacks hybrid PQC. Consider hybrid scheme.",
    "PQ_SAFE": "Post-Quantum safe (AES-256, SHA-384+, ML-KEM, ML-DSA, SPHINCS+).",
    "PQ_PARAM_BELOW_POLICY": "PQ algorithm in use but the parameter set is below the selected policy profile.",
}


# ─── Layer 1: CRYPTO (primitives) ──────────────────────────────────────────────

CRYPTO_CATALOG = {
    # hashes
    "md5": {"risk": "BROKEN_NOW", "replace_with": "SHA-384/SHA-512 or SHA-3"},
    "sha1": {"risk": "BROKEN_NOW", "replace_with": "SHA-384/SHA-512 or SHA-3"},
    "sha256": {"risk": "PQ_SAFE", "note": "Acceptable. SHA-384/512 preferred for forensic long-lived hash chains."},
    "sha384": {"risk": "PQ_SAFE"},
    "sha512": {"risk": "PQ_SAFE"},
    "sha3": {"risk": "PQ_SAFE"},
    "blake3": {"risk": "PQ_SAFE"},
    # symmetric ciphers
    "des": {"risk": "BROKEN_NOW", "replace_with": "AES-256"},
    "3des": {"risk": "BROKEN_NOW", "replace_with": "AES-256"},
    "rc4": {"risk": "BROKEN_NOW", "replace_with": "ChaCha20-Poly1305"},
    "blowfish": {"risk": "BROKEN_NOW", "replace_with": "AES-256"},
    "aes-128": {"risk": "TRANSITION_REQUIRED", "note": "Grover reduces to 64-bit quantum security. Migrate to AES-256."},
    "aes-192": {"risk": "PQ_SAFE", "note": "96-bit quantum. Acceptable."},
    "aes-256": {"risk": "PQ_SAFE"},
    "chacha20": {"risk": "PQ_SAFE"},
    # asymmetric
    "rsa_1024": {"risk": "BROKEN_NOW"},
    "rsa_2048": {"risk": "SNDL_VULNERABLE", "replace_with": "general profile: hybrid X25519MLKEM768 (RFC 10024); cnsa2 profile: ML-KEM-1024 (NSA does not require hybrid)"},
    "rsa_3072": {"risk": "SNDL_VULNERABLE", "note": "Better than 2048 but not PQ-safe"},
    "rsa_4096": {"risk": "SNDL_VULNERABLE"},
    "ecdsa_p256": {"risk": "SNDL_VULNERABLE"},
    "ecdsa_p384": {"risk": "SNDL_VULNERABLE"},
    "ecdsa_p521": {"risk": "SNDL_VULNERABLE"},
    "ecdsa_secp192": {"risk": "BROKEN_NOW"},
    "ecdsa_secp224": {"risk": "BROKEN_NOW"},
    "ed25519": {"risk": "SNDL_VULNERABLE", "note": "Classically secure. general profile: hybrid with ML-DSA; cnsa2 profile: EdDSA is not an NSA-approved algorithm"},
    "x25519": {"risk": "SNDL_VULNERABLE", "note": "Migrate to hybrid X25519+ML-KEM"},
    "dh_512": {"risk": "BROKEN_NOW"},
    "dh_768": {"risk": "BROKEN_NOW"},
    "dh_1024": {"risk": "SNDL_VULNERABLE"},
    "dh_2048": {"risk": "SNDL_VULNERABLE"},
    # PQ safe
    "ml_kem": {"risk": "PQ_SAFE", "note": "CRYSTALS-Kyber / FIPS-203"},
    "ml_dsa": {"risk": "PQ_SAFE", "note": "CRYSTALS-Dilithium / FIPS-204"},
    "slh_dsa": {"risk": "PQ_SAFE", "note": "SPHINCS+ / FIPS-205"},
}


# ─── v2 (2026-12-03): policy profiles, parameter-level checks, TLS PQ key-exchange by GROUP ───────────────
# Sources (read 2026-12-03; labels: VERIFIED = read in the primary document, SECONDARY = news report):
#   NSA CSA "Immediate Actions to Push Toward Post-Quantum" (Dec 2026, PP-26-4956)          VERIFIED
#   NSA "CNSA Suite 2.0 and Quantum Computing FAQ" v2.2 (Oct 2026, PP-26-3194)              VERIFIED
#   ASD ACSC / CISA / NSA "Post-quantum questions to ask your vendors" (2026)               VERIFIED
#   The Hacker News 2026-12-01 on the CIRG assessment of the Anthropic lattice papers        SECONDARY
PQ_PROFILES = {
    "general": {
        "name": "General practice (CIRG 2026-12 + IETF RFC 10024 hybrid TLS)",
        "kem": "X25519MLKEM768 hybrid today; highest ML-KEM level each application supports",
        "signature": "ML-DSA at the highest level supported; keep classical signatures alongside until PQ PKI is ready",
        "hybrid": "recommended (combine schemes with different mathematical foundations); design for fast replacement (crypto-agility)",
        "min_ml_kem": 768, "min_ml_dsa": 65,
        "tls_good_groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"],
        "timeline": [],
        "sources": ["The Hacker News 2026-12-01 (CIRG recommendations) [SECONDARY]", "NSA CSA Dec 2026: hybrid per IETF RFC 10024 [VERIFIED]"],
    },
    "cnsa2": {
        "name": "CNSA 2.0 (national security systems; NSA)",
        "kem": "ML-KEM-1024 (FIPS 203)",
        "signature": "ML-DSA-87 (FIPS 204); LMS or XMSS (SP 800-208) for firmware/software signing; HSS and XMSS^MT NOT allowed",
        "symmetric_hash": "AES-256; SHA-384 or SHA-512 (SHA3-384/512 only for internal hardware integrity checks)",
        "interim_cnsa1": "ECDH/ECDSA P-384, SHA-384, RSA >= 3072 (CNSA 1.0); not approved: DSA, EdDSA, other curves, deprecated DH groups, pairing-based",
        "hybrid": "NOT required by NSA; only hybrids NSA specified publicly count as CNSA 2.0 compliant; 'hybrid' alone does not mean quantum-resistant (FAQ v2.2)",
        "min_ml_kem": 1024, "min_ml_dsa": 87,
        "tls_good_groups": ["MLKEM1024"],
        "timeline": [
            "2027-01-01: NSA expects NEW deployments to be CNSA 2.0 compliant (FAQ v2.2) [VERIFIED]",
            "2027: NIAP stops accepting products that have not started the quantum transition; archiving of non-conforming certificates expected from late 2027 (FAQ v2.2) [VERIFIED]",
            "2030-12-31: fielded commercial equipment must be transitioned (CNSSP 15, per FAQ v2.2); dates vary by equipment type [VERIFIED]",
        ],
        "sources": ["NSA CSA Dec 2026, Table I/II [VERIFIED]", "NSA CNSA 2.0 FAQ v2.2 Oct 2026 [VERIFIED]"],
    },
}

WATCHED_SCHEMES = {
    "hawk": "HAWK (NIST additional-signature candidate): its team withdrew it after a key recovery on HAWK-256 derived with an AI model in July 2026 (The Hacker News 2026-12-01) [SECONDARY]. Do not plan on it.",
    "structured_lattices": "CIRG (21 cryptographers, 2026-12): the new quantum attack on module-lattice math is theoretical and 'galactic' for ML-KEM/ML-DSA parameters; confidence in structured lattices over the long term is reduced -> keep migrating, prefer higher levels, hybrids where policy allows, and crypto-agility [SECONDARY]. Primary papers not yet read.",
}

VENDOR_QUESTION_PHASES = [  # ASD ACSC / CISA / NSA questionnaire; phase names from its five tables [VERIFIED]
    "1 Locate and inventory cryptographic dependencies (CBOM or equivalent; where is cryptography implemented?)",
    "2 Assess risk to individual systems",
    "3 Triage and prioritise systems for transition",
    "4 Implement post-quantum cryptographic algorithms",
    "5 Communicate with vendors and educate stakeholders",
]

CRYPTO_AGILITY_CHECKLIST = [
    "Central inventory of algorithms/parameters per system (CBOM) kept current",
    "Algorithm choice is configuration, not code (no hard-coded primitives)",
    "Spare memory/CPU/firmware-update path to add new algorithms (NSA FAQ v2.2: agility is necessary for the transition)",
    "Ability to swap a scheme quickly if a flaw appears (CIRG recommendation)",
    "Roots of trust: RSA 3072 or P-384 base size when updating CAs (NSA CSA Dec 2026)",
]

PQ_TLS_GROUP_CANDIDATES = [  # (openssl group name, kind)
    ("X25519MLKEM768", "hybrid"), ("SecP256r1MLKEM768", "hybrid"), ("SecP384r1MLKEM1024", "hybrid"),
    ("MLKEM768", "pure"), ("MLKEM1024", "pure"),
]
_NEGOTIATED_RE = re.compile(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_\-<>]+)|(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_\-]+)", re.I)


def _s_client_group(host, port, group, timeout=10):
    """Offer ONLY `group` in a TLS 1.3 handshake. Returns ('ok', negotiated) | ('rejected', None) | ('untestable', reason)."""
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-tls1_3", "-groups", group]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return "untestable", "openssl not installed"
    except subprocess.TimeoutExpired:
        return "untestable", "timeout"
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    low = out.lower()
    if "unknown group" in low or "unsupported group" in low or "error with command" in low or "invalid" in low and "groups" in low:
        return "untestable", "local OpenSSL does not know this group"
    for m in _NEGOTIATED_RE.finditer(out):
        name = (m.group(1) or m.group(2) or "").strip()
        if name.strip("<>").upper() in ("NULL", "NONE", ""):
            continue  # a failed handshake prints "Negotiated TLS1.3 group: <NULL>"
        if name.lower() == group.lower() and "cipher is (none)" not in low:
            return "ok", name
        return "rejected", name
    if "connect:errno" in low or "connection refused" in low or "getaddrinfo" in low:
        return "untestable", "connection failed"
    return "rejected", None


def audit_tls_pq_groups(host, port=443, profile="general"):
    """TLS 1.3 PQ key exchange is negotiated through the key-share GROUP (e.g. X25519MLKEM768), not the cipher suite."""
    prof = PQ_PROFILES.get(profile, PQ_PROFILES["general"])
    base = {"layer": "SYSTEM", "sub": "TLS-PQ-GROUP", "host": f"{host}:{port}", "profile": profile}
    accepted, rejected, untestable = [], [], []
    for group, kind in PQ_TLS_GROUP_CANDIDATES:
        state, info = _s_client_group(host, port, group)
        (accepted if state == "ok" else rejected if state == "rejected" else untestable).append((group, kind, info))
    findings = []
    if accepted:
        names = [g for g, _k, _i in accepted]
        good = [g for g in names if g in prof["tls_good_groups"]]
        findings.append(dict(base, description=f"TLS 1.3 accepts PQ key exchange group(s): {', '.join(names)}",
                             risk="PQ_SAFE" if good else "PQ_PARAM_BELOW_POLICY",
                             note=("meets the %s profile" % profile) if good else
                             "profile %s expects %s" % (profile, ", ".join(prof["tls_good_groups"]))))
    elif len(untestable) == len(PQ_TLS_GROUP_CANDIDATES):
        findings.append(dict(base, description="PQ key exchange could NOT be tested (%s)" % untestable[0][2],
                             note="inconclusive: no claim made about this host"))
    else:
        findings.append(dict(base, description="TLS 1.3 did not accept any PQ key exchange group (tested: %s)" %
                             ", ".join(g for g, _k, _i in rejected),
                             risk="SNDL_VULNERABLE",
                             note=("enable X25519MLKEM768 (IETF RFC 10024)" if profile == "general" else
                                   "CNSA 2.0 expects ML-KEM-1024 key establishment; follow the CNSA 2.0 TLS profile (IETF draft) and NSA guidance")))
    return findings


_PARAM_SUFFIXES = {".py", ".js", ".ts", ".go", ".java", ".rs", ".c", ".h", ".cpp", ".cs", ".json", ".yaml", ".yml",
                   ".toml", ".conf", ".cfg", ".tf", ".ini", ".sh"}
_PARAM_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "reports", "backups"}
PQ_PARAM_PATTERNS = [
    (re.compile(r"ml[-_ ]?kem[-_ ]?(512|768|1024)", re.I), "ml-kem"),
    (re.compile(r"ml[-_ ]?dsa[-_ ]?(44|65|87)", re.I), "ml-dsa"),
    (re.compile(r"\bkyber[-_ ]?(512|768|1024)\b", re.I), "kyber-draft"),
    (re.compile(r"\bdilithium[-_ ]?([2-5])\b", re.I), "dilithium-draft"),
    (re.compile(r"\bhawk[-_ ]?(?:256|512|1024)?\b", re.I), "hawk"),
    (re.compile(r"\b(hss|xmss[-_ ]?mt)\b", re.I), "hss-xmssmt"),
    (re.compile(r"\b(ed25519|ed448|eddsa)\b", re.I), "eddsa"),
    (re.compile(r"\b(falcon|fn[-_ ]?dsa)\b", re.I), "falcon"),
    (re.compile(r"\b(slh[-_ ]?dsa|sphincs\+?)", re.I), "slh-dsa"),
]


def audit_pq_params(target, profile="general", max_files=3000):
    """Parameter-level look at PQ algorithm names in text/config/source (v1 counted any 'kyber/ml-kem' as good)."""
    prof = PQ_PROFILES.get(profile, PQ_PROFILES["general"])
    root = Path(target)
    _set_scan_root(root)
    files = [root] if root.is_file() else []
    if root.is_dir():
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in _PARAM_SKIP_DIRS]
            for f in fn:
                if Path(f).suffix.lower() in _PARAM_SUFFIXES:
                    files.append(Path(dp) / f)
                    if len(files) >= max_files:
                        break
            if len(files) >= max_files:
                break
    findings = []
    for fp in files:
        try:
            if fp.stat().st_size > 1_000_000:
                continue
            if _in_vendor_dir(fp) or _is_test_path(fp) or (fp.suffix.lower() in _CONFIG_EXTS and _is_knowledge_path(fp)):
                continue
            lines = fp.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for ln, line in enumerate(lines, 1):
            for rx, kind in PQ_PARAM_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                risk, desc, note = None, None, None
                level = None
                try:
                    level = int(m.group(1))
                except (IndexError, ValueError):
                    level = None
                if kind == "ml-kem" and level and level < prof["min_ml_kem"]:
                    risk, desc = "PQ_PARAM_BELOW_POLICY", f"ML-KEM-{level} is below the {profile} profile minimum (ML-KEM-{prof['min_ml_kem']})"
                elif kind == "ml-dsa" and level and level < prof["min_ml_dsa"]:
                    risk, desc = "PQ_PARAM_BELOW_POLICY", f"ML-DSA-{level} is below the {profile} profile minimum (ML-DSA-{prof['min_ml_dsa']})"
                elif kind in ("kyber-draft", "dilithium-draft"):
                    risk, desc = "TRANSITION_REQUIRED", "pre-standard Kyber/Dilithium name: confirm FIPS 203/204 final (ML-KEM/ML-DSA) is what is implemented"
                elif kind == "hawk":
                    risk, desc, note = "TRANSITION_REQUIRED", "HAWK referenced: scheme withdrawn (see WATCHED_SCHEMES)", WATCHED_SCHEMES["hawk"]
                elif kind == "hss-xmssmt" and profile == "cnsa2":
                    risk, desc = "PQ_PARAM_BELOW_POLICY", "HSS / XMSS^MT are not allowed by NSA (only LMS and XMSS from SP 800-208)"
                elif kind == "eddsa" and profile == "cnsa2":
                    risk, desc = "SNDL_VULNERABLE", "EdDSA is not an approved algorithm in CNSA 1.0/2.0 (NSA CSA Dec 2026)"
                elif kind == "slh-dsa" and profile == "cnsa2":
                    risk, desc = "PQ_PARAM_BELOW_POLICY", "SLH-DSA/SPHINCS+ is not approved for any use in NSS (NSA CNSA 2.0 FAQ v2.2)"
                elif kind == "falcon" and profile == "cnsa2":
                    risk, desc = "PQ_PARAM_BELOW_POLICY", "Falcon/FN-DSA is not listed in CNSA 2.0 Table I (ML-DSA-87 is the signature)"
                if risk:
                    findings.append({"layer": "CRYPTO", "sub": "PQ-PARAMS", "file": str(fp), "line": ln,
                                     "match": line.strip()[:100], "description": desc, "risk": risk,
                                     "profile": profile, **({"note": note} if note else {})})
    return findings


def pq_guidance(profile="general"):
    prof = PQ_PROFILES.get(profile, PQ_PROFILES["general"])
    return {"profile": profile, "name": prof["name"], "kem": prof["kem"], "signature": prof["signature"],
            "hybrid": prof["hybrid"], "timeline": prof["timeline"], "sources": prof["sources"],
            "watched_schemes": WATCHED_SCHEMES, "crypto_agility_checklist": CRYPTO_AGILITY_CHECKLIST,
            "vendor_questionnaire_phases": VENDOR_QUESTION_PHASES}


# ─── Layer 2: CODE patterns ─────────────────────────────────────────────────────

CODE_PATTERNS = [
    # Weak hashes in code
    (r'hashlib\.md5\(', "Python hashlib.md5", "BROKEN_NOW"),
    (r'hashlib\.sha1\(', "Python hashlib.sha1", "BROKEN_NOW"),
    (r'MessageDigest\.getInstance\(["\']MD5', "Java MD5", "BROKEN_NOW"),
    (r'MessageDigest\.getInstance\(["\']SHA-?1', "Java SHA-1", "BROKEN_NOW"),
    (r'crypto\.createHash\(["\']md5', "NodeJS md5", "BROKEN_NOW"),
    (r'crypto\.createHash\(["\']sha1', "NodeJS sha1", "BROKEN_NOW"),
    # Weak ciphers in code
    (r'Cipher\.getInstance\(["\'](?:DES|DES/|DES_|Blowfish|RC4)', "Java weak cipher", "BROKEN_NOW"),
    (r'from Crypto\.Cipher import (?:DES|ARC4|Blowfish)', "PyCryptodome weak cipher", "BROKEN_NOW"),
    # Weak RSA in code
    (r'RSA\.generate\(\s*(?:512|768|1024|2048)', "Python RSA.generate<3072", "SNDL_VULNERABLE"),
    (r'keytool.*-keysize\s+(?:512|768|1024|2048)', "keytool RSA weak", "SNDL_VULNERABLE"),
    (r'openssl\s+genrsa\s+(?:512|768|1024|2048)', "openssl RSA weak", "SNDL_VULNERABLE"),
    # insecure random
    (r'\brandom\.random\(\)', "Python random.random (not cryptographic)", "BROKEN_NOW"),
    (r'\bMath\.random\(\)', "JS Math.random (not cryptographic)", "BROKEN_NOW"),
    # JWT alg none
    (r'"alg"\s*:\s*"none"', "JWT alg=none", "BROKEN_NOW"),
    (r'generateKeyPair(?:Sync)?\(\s*[\'"]rsa[\'"][^)]*modulusLength\s*:\s*(?:512|768|1024|2048)', "Node RSA modulusLength < 3072", "SNDL_VULNERABLE"),
    (r'createSign\(\s*[\'"]RSA-', "Node RSA signature (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'generateKeyPair(?:Sync)?\(\s*[\'"](?:ec|x25519|ed25519|dh)[\'"]', "Node EC/X25519/Ed25519 key generation (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'createCipheriv\(\s*[\'"]aes-128-', "AES-128 (Grover leaves ~64-bit quantum security)", "TRANSITION_REQUIRED"),
    (r'generate_private_key\([^)]*key_size\s*=\s*(?:512|768|1024|2048)', "Python cryptography RSA key_size < 3072", "SNDL_VULNERABLE"),
    (r'rsa\.GenerateKey\([^,]+,\s*(?:512|768|1024|2048)\)', "Go RSA key < 3072", "SNDL_VULNERABLE"),
    (r'(?:KeyPairGenerator|KeyFactory|Cipher|Signature)\.getInstance\(\s*["\'](?:RSA|EC|ECDSA|DSA|DH|ECDH)\b', "Java public-key algorithm in use (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'\bRSA\.(?:generate|importKey|import_key)\((?![^)]*(?:512|768|1024|2048))', "Python RSA key in use (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'rsa\.generate_private_key\((?![^)]*key_size\s*=\s*(?:512|768|1024|2048))', "Python cryptography RSA key (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'\b(?:ec|ECC)\.(?:generate_private_key|generate)\(', "Python EC key in use (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'rsa\.GenerateKey\([^,]+,\s*(?!512|768|1024|2048)\d+\)', "Go RSA key in use (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'ecdsa\.GenerateKey\(', "Go ECDSA key in use (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'(?m)^\s*(?:from\s+(?:Crypto|Cryptodome)\.PublicKey\s+import\s+[^\n]*\b(?:RSA|ECC|DSA)\b|from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+[^\n]*\b(?:rsa|ec|dsa|dh)\b)', "Imports a quantum-vulnerable public-key library (inventory)", "SNDL_VULNERABLE"),
    (r'(?m)^\s*"crypto/(?:rsa|ecdsa|elliptic|dsa)"', "Go imports a quantum-vulnerable public-key package (inventory)", "SNDL_VULNERABLE"),
    (r'require\(\s*[\'"](?:node-rsa|jsrsasign|elliptic|node-forge)[\'"]\s*\)', "JS imports a public-key library (quantum-vulnerable algorithms)", "SNDL_VULNERABLE"),
    (r'[\'"]alg[\'"]\s*:\s*[\'"](?:RS|PS|ES)(?:256|384|512)[\'"]', "JWT/JWKS RSA or ECDSA signature algorithm (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'[\'"]kty[\'"]\s*:\s*[\'"](?:RSA|EC)[\'"]', "JWK with RSA/EC key type (quantum-vulnerable)", "SNDL_VULNERABLE"),
    (r'ssl_ciphers\s+[^;\n]*(?:RC4|3DES|DES-CBC|MD5|NULL|EXPORT|aNULL)', "Weak cipher in ssl_ciphers", "BROKEN_NOW"),
    (r'[\'"]-newkey[\'"]\s*,\s*[\'"]rsa:(?:512|768|1024|2048)[\'"]', "openssl req RSA key < 3072 (argument list)", "SNDL_VULNERABLE"),
    (r'openssl\s+req\b[^\n]*-newkey\s+rsa:(?:512|768|1024|2048)\b', "openssl req RSA key < 3072", "SNDL_VULNERABLE"),
    (r'rsa_keygen_bits\s*[:=]\s*(?:512|768|1024|2048)\b', "openssl genpkey RSA key < 3072", "SNDL_VULNERABLE"),
    (r'ssh-keygen\b[^\n]*-t\s+rsa\b', "ssh-keygen RSA key (quantum-vulnerable)", "SNDL_VULNERABLE"),
    # plaintext passwords
    (r'password\s*=\s*["\'](?!\$|`|\{\{|<|%)[^"\']+["\']', "Password hardcoded", "BROKEN_NOW"),
    (r'=\s*["\'](?:MD5|SHA-?1)["\']\s*;', "Weak hash name kept in a constant (possible indirect use)", "TRANSITION_REQUIRED"),
    # weak TLS config
    (r'SSLv(?:2|3)|TLSv?1\.0|TLSv?1\.1', "Obsolete TLS version", "BROKEN_NOW"),
    (r'SSL_OP_NO_TLSv1_[23]', "TLS force downgrade", "BROKEN_NOW"),
]


def audit_crypto_primitives(text_or_file):
    """Layer 1: detect cryptographic primitives in use."""
    findings = []
    text = text_or_file if isinstance(text_or_file, str) else Path(text_or_file).read_text(errors="replace")
    text_lower = text.lower()
    for algo, meta in CRYPTO_CATALOG.items():
        if algo.replace("_", "-") in text_lower or algo in text_lower:
            findings.append({
                "layer": "CRYPTO",
                "algorithm": algo,
                "risk": meta["risk"],
                "description": RISK_PQ[meta["risk"]],
                "note": meta.get("note", ""),
                "replace_with": meta.get("replace_with", ""),
            })
    return findings


def audit_code(path):
    """Layer 2: recursive source code scan for weak crypto patterns."""
    p = Path(path)
    if not p.exists():
        return [{"error": f"Path not found: {path}"}]
    _set_scan_root(p)
    findings = []
    files = [p] if p.is_file() else list(p.rglob("*"))
    code_exts = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".cpp", ".c", ".h", ".rs", ".sh", ".kt"} | _CONFIG_EXTS

    for f in files:
        if not f.is_file():
            continue
        if f.suffix.lower() not in code_exts:
            continue
        if _in_vendor_dir(f):
            continue
        if f.name in _LOCKFILES or _is_test_path(f) or (f.suffix.lower() in _CONFIG_EXTS and _is_knowledge_path(f)):
            continue
        if f.stat().st_size > 10_000_000:  # skip >10MB
            continue
        try:
            content = f.read_text(errors="replace")
        except Exception:
            continue
        for pattern, desc, risk in CODE_PATTERNS:
            for m in re.finditer(pattern, content):
                line_num = content[:m.start()].count("\n") + 1
                line_text = content.split("\n")[line_num - 1] if line_num <= content.count("\n") + 1 else ""
                if "pq-audit: noqa" in line_text:
                    continue
                if desc != "Password hardcoded" and _is_comment_line(line_text, f.suffix.lower()):
                    continue
                if "random" in desc.lower() and not _security_context(content, m.start()):
                    continue
                if desc == "Password hardcoded" and not _real_password_literal(m.group(0), f):
                    continue
                findings.append({
                    "layer": "CODE",
                    "file": str(f),
                    "line": line_num,
                    "description": desc,
                    "risk": risk,
                    "match": m.group(0)[:100],
                })
    return findings


# ─── Layer 3: SYSTEM (TLS / SSH / PGP / certs) ─────────────────────────────────

def audit_tls(host, port=443, profile="general"):
    """Layer 3a: TLS/SSL configuration of a host."""
    findings = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                version = ssock.version()

                # Version
                if version in ("TLSv1", "TLSv1.1", "SSLv3"):  # pq-audit: noqa — detection string, not usage
                    findings.append({
                        "layer": "SYSTEM", "sub": "TLS",
                        "host": f"{host}:{port}",
                        "description": f"TLS version obsoleta: {version}",
                        "risk": "BROKEN_NOW",
                    })
                elif version == "TLSv1.2":
                    findings.append({
                        "layer": "SYSTEM", "sub": "TLS",
                        "host": f"{host}:{port}",
                        "description": "TLS 1.2 aceptable pero 1.3 preferido",
                        "risk": "TRANSITION_REQUIRED",
                    })

                # Cipher
                if cipher:
                    cipher_name = cipher[0]
                    if any(weak in cipher_name.upper() for weak in ["RC4", "DES", "3DES", "MD5", "EXPORT", "NULL"]):
                        findings.append({
                            "layer": "SYSTEM", "sub": "TLS",
                            "host": f"{host}:{port}",
                            "description": f"Weak cipher: {cipher_name}",
                            "risk": "BROKEN_NOW",
                        })
    except Exception as e:
        findings.append({
            "layer": "SYSTEM", "sub": "TLS",
            "host": f"{host}:{port}",
            "error": str(e),
        })
    findings.extend(audit_tls_pq_groups(host, port, profile))
    findings.extend(audit_tls_cert(host, port, profile))
    return findings


def audit_ssh_config(host, port=22):
    """Layer 3b: SSH configuration (kex algorithms, host keys, ciphers)."""
    findings = []
    try:
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             "-o", "StrictHostKeyChecking=no",
             "-Q", "kex"],
            capture_output=True, text=True, timeout=15,
        )
        # Currently only tests if local ssh supports PQ. Ideally remote scan with ssh-audit.
        findings.append({
            "layer": "SYSTEM", "sub": "SSH",
            "host": f"{host}:{port}",
            "note": "Usar ssh-audit para analisis completo",
            "description": "SSH audit requires ssh-audit tool",
            "risk": "TRANSITION_REQUIRED",
        })
    except Exception as e:
        findings.append({"error": str(e)})
    return findings


# ─── v2.1: X.509 parsing for current OpenSSL, certificate checks inside the TLS audit, embedded keys in binaries, evidence metadata ───
TOOL_VERSION = "2.1.0"

_X509_BITS_RE = re.compile(r"(?:RSA )?Public-Key:\s*\((\d+) bit\)")
_X509_PKALG_RE = re.compile(r"Public Key Algorithm:\s*(\S+)")
_X509_SIGALG_RE = re.compile(r"Signature Algorithm:\s*(\S+)")
_X509_CURVE_RE = re.compile(r"(?:NIST CURVE|ASN1 OID):\s*(\S+)")


def _x509_findings(text, ref, profile="general", sub="X509"):
    """Classify an `openssl x509 -text` dump: signature hash, key algorithm, key size/curve, PQ certificate algorithms."""
    prof = PQ_PROFILES.get(profile, PQ_PROFILES["general"])
    base = {"layer": "SYSTEM", "sub": sub}
    base["file" if os.path.exists(ref) else "host"] = ref
    findings = []
    sig = (_X509_SIGALG_RE.search(text) or [None, ""])[1]
    pk = (_X509_PKALG_RE.search(text) or [None, ""])[1]
    low_sig = sig.lower()
    if low_sig.startswith("md5") or "md5with" in low_sig:
        findings.append(dict(base, description="Certificate signed with MD5", risk="BROKEN_NOW", signature_algorithm=sig))
    elif low_sig.startswith("sha1") or "sha1with" in low_sig:
        findings.append(dict(base, description="Certificate signed with SHA-1", risk="BROKEN_NOW", signature_algorithm=sig))
    bits_m = _X509_BITS_RE.search(text)
    bits = int(bits_m.group(1)) if bits_m else None
    pkl = pk.lower()
    if pkl.startswith("rsa") and bits:
        std = bits in (1024, 2048, 3072, 4096, 7680, 8192, 15360)
        extra = "" if std else " (non-standard modulus size)"
        if bits < 2048:
            findings.append(dict(base, description=f"RSA key {bits}-bit below the 2048-bit minimum{extra}", risk="BROKEN_NOW",
                                 key_algorithm="RSA", key_bits=bits))
        else:
            note = "any RSA key is quantum-vulnerable (Shor); migrate authentication to ML-DSA when the PKI supports it"
            if profile == "cnsa2" and bits < 3072:
                note += "; CNSA 1.0 interim minimum is RSA 3072"
            findings.append(dict(base, description=f"RSA key {bits}-bit: quantum-vulnerable{extra}", risk="SNDL_VULNERABLE",
                                 key_algorithm="RSA", key_bits=bits, note=note))
    elif "ecpublickey" in pkl or pkl.startswith("ec"):
        curve = (_X509_CURVE_RE.search(text) or [None, "unknown"])[1]
        cl = curve.lower()
        if any(w in cl for w in ("secp192", "prime192", "secp224", "224r1")):
            findings.append(dict(base, description=f"EC curve {curve} deprecated", risk="BROKEN_NOW", key_algorithm="EC", curve=curve))
        else:
            note = "EC keys are quantum-vulnerable (Shor)"
            if profile == "cnsa2" and not any(c in cl for c in ("384", "521")):
                note += "; curves other than P-384/P-521 are not approved by NSA"
            findings.append(dict(base, description=f"EC key on {curve}: quantum-vulnerable", risk="SNDL_VULNERABLE",
                                 key_algorithm="EC", curve=curve, note=note))
    elif pkl in ("ed25519", "ed448"):
        note = "EdDSA is quantum-vulnerable" + ("; EdDSA is not an NSA-approved algorithm (CNSA 1.0/2.0)" if profile == "cnsa2" else "")
        findings.append(dict(base, description=f"{pk} key: quantum-vulnerable", risk="SNDL_VULNERABLE", key_algorithm=pk, note=note))
    else:
        m = re.search(r"ML-DSA-(44|65|87)", pk + " " + sig, re.I)
        if m:
            lvl = int(m.group(1))
            below = lvl < prof["min_ml_dsa"]
            findings.append(dict(base, description=f"ML-DSA-{lvl} certificate", key_algorithm=f"ML-DSA-{lvl}",
                                 risk="PQ_PARAM_BELOW_POLICY" if below else "PQ_SAFE",
                                 note=f"profile {profile} expects ML-DSA-{prof['min_ml_dsa']} or higher" if below else "meets the profile"))
        elif re.search(r"SLH-DSA", pk + " " + sig, re.I):
            not_nss = profile == "cnsa2"
            findings.append(dict(base, description="SLH-DSA certificate", key_algorithm="SLH-DSA",
                                 risk="PQ_PARAM_BELOW_POLICY" if not_nss else "PQ_SAFE",
                                 note="SLH-DSA is not approved for any use in NSS (NSA CNSA 2.0 FAQ v2.2)" if not_nss else "NIST FIPS 205"))
    return findings


def audit_x509_cert(cert_path, profile="general"):
    """Layer 3c: certificate file (PEM or DER) -> key algorithm/size, curve, signature hash, PQ certificate algorithms."""
    for inform in ("PEM", "DER"):
        try:
            r = subprocess.run(["openssl", "x509", "-inform", inform, "-in", cert_path, "-noout", "-text"],
                               capture_output=True, text=True, timeout=15)
        except Exception as e:
            return [{"error": str(e)}]
        if r.returncode == 0:
            return _x509_findings(r.stdout, cert_path, profile)
    return [{"error": f"openssl could not read {cert_path}: {r.stderr[:160]}"}]


def audit_x509_der(der, ref, profile="general", sub="TLS-CERT"):
    try:
        r = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text"], input=der, capture_output=True, timeout=15)
    except Exception as e:
        return [{"error": str(e)}]
    if r.returncode != 0:
        return []
    return _x509_findings(r.stdout.decode("utf-8", "replace"), ref, profile, sub)


CHROME_P256_CA_DATE = "2027-03-15"
_P256_NAMES = ("prime256v1", "secp256r1", "p-256")
_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def _tls_served_chain_pems(host, port=443):
    """Certificates the server sends (leaf first) as PEM strings, via `openssl s_client -showcerts`; [] on any failure."""
    try:
        r = subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"],
                           input=b"", capture_output=True, timeout=20)
    except Exception:
        return []
    return _PEM_RE.findall(r.stdout.decode("utf-8", "replace"))


def classify_ca_chain_p256(pems, ref, profile="general"):
    """Chrome announced (2026-12-04) that from 2027-03-15 it distrusts chains containing a CA key that uses ECDSA P-256.
    Only CA certificates count (every certificate after the leaf); the leaf key is NOT the trigger. The chain is judged as served:
    the root is often not sent and cross-signed paths can differ by client, so confirm with the CA before acting."""
    findings = []
    for depth, pem in enumerate(pems[1:], start=1):
        try:
            r = subprocess.run(["openssl", "x509", "-noout", "-subject", "-text"], input=pem.encode(), capture_output=True, timeout=15)
        except Exception:
            continue
        if r.returncode != 0:
            continue
        text = r.stdout.decode("utf-8", "replace")
        pk = (_X509_PKALG_RE.search(text) or [None, ""])[1].lower()
        curve = (_X509_CURVE_RE.search(text) or [None, ""])[1]
        if not (("ecpublickey" in pk or pk.startswith("ec")) and curve.lower() in _P256_NAMES):
            continue
        subj = (re.search(r"^subject=\s*(.+)$", text, re.M) or [None, "unknown"])[1].strip()[:120]
        findings.append({"layer": "SYSTEM", "sub": "TLS-CHAIN", "host": ref, "chain_depth": depth, "ca_subject": subj,
                         "description": f"CA key in the served chain uses ECDSA P-256 (depth {depth}): Chrome distrusts such chains from {CHROME_P256_CA_DATE}",
                         "risk": "TRANSITION_REQUIRED", "key_algorithm": "EC", "curve": curve,
                         "note": "needs a chain with no P-256 CA key (ask the CA; CNSA 1.0 suites are preferred by Chrome); the server's own key type and "
                                 "hybrid key agreement are separate tasks and do not change this result"})
    return findings


def audit_tls_chain_p256(host, port=443, profile="general"):
    pems = _tls_served_chain_pems(host, port)
    return classify_ca_chain_p256(pems, f"{host}:{port}", profile) if len(pems) > 1 else []


def audit_tls_cert(host, port=443, profile="general"):
    """The certificate authenticates the server: a PQ key exchange does not make an RSA/ECDSA certificate quantum-safe."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return []
    leaf = audit_x509_der(der, f"{host}:{port}", profile) if der else []
    return leaf + audit_tls_chain_p256(host, port, profile)


_RSA_OID = bytes.fromhex("06092a864886f70d010101")
_PQ_OIDS = {bytes.fromhex("0609608648016503040401"): "ML-KEM-512", bytes.fromhex("0609608648016503040402"): "ML-KEM-768",
            bytes.fromhex("0609608648016503040403"): "ML-KEM-1024", bytes.fromhex("0609608648016503040311"): "ML-DSA-44",
            bytes.fromhex("0609608648016503040312"): "ML-DSA-65", bytes.fromhex("0609608648016503040313"): "ML-DSA-87"}


def _der_len(b, i):
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def audit_binary_crypto(path, max_bytes=64 * 1024 * 1024):
    """Static look inside any file/binary: embedded RSA SubjectPublicKeyInfo (incl. inside certificates) -> modulus size; PQ algorithm OIDs."""
    p = Path(path)
    if not p.is_file():
        return []
    if p.stat().st_size > max_bytes:
        return [{"layer": "SOFTWARE", "sub": "RE-CRYPTO", "file": str(p), "description": f"larger than {max_bytes} bytes: embedded-key scan skipped"}]
    data = p.read_bytes()
    findings = []
    for m in re.finditer(re.escape(_RSA_OID), data):
        i = m.end()
        try:
            if data[i:i + 2] == b"\x05\x00":
                i += 2
            if data[i] != 0x03:
                continue
            _, i = _der_len(data, i + 1)
            i += 1
            if data[i] != 0x30:
                continue
            _, i = _der_len(data, i + 1)
            if data[i] != 0x02:
                continue
            ln, i = _der_len(data, i + 1)
            bits = int.from_bytes(data[i:i + ln], "big").bit_length()
        except IndexError:
            continue
        if bits < 512:
            continue
        std = bits in (1024, 2048, 3072, 4096, 7680, 8192, 15360)
        findings.append({"layer": "SOFTWARE", "sub": "RE-RSA", "file": str(p), "offset": m.start(), "key_algorithm": "RSA", "key_bits": bits,
                         "description": f"embedded RSA public key, modulus {bits} bits" + ("" if std else " (non-standard size)"),
                         "risk": "BROKEN_NOW" if bits < 2048 else "SNDL_VULNERABLE"})
    for oid, name in _PQ_OIDS.items():
        if oid in data:
            findings.append({"layer": "SOFTWARE", "sub": "RE-PQ", "file": str(p), "description": f"embedded OID for {name} (presence only, usage not verified)",
                             "key_algorithm": name})
    return findings


_VENDOR_DIRS = {"node_modules", ".git", "vendor", "target", "build", "dist", "__pycache__", "venv", ".venv", "site-packages", ".tox"}
_SECURITY_CONTEXT_RE = re.compile(r"\b(?:token|secret|nonce|salt|passw\w*|session\w*|csrf|otp|iv|uuid|crypt\w*|sign(?:ature|ing)?)\b|(?:api|secret|private|session|crypto)[_-]?key", re.I)


_SCAN_ROOT = None


def _set_scan_root(p):
    """Skip rules (vendored, test, knowledge dirs) are relative to the scanned directory; an explicit single file is never skipped."""
    global _SCAN_ROOT
    _SCAN_ROOT = p if p.is_dir() else None


def _rel_dirs(path):
    if _SCAN_ROOT is None:
        return None
    try:
        return Path(path).relative_to(_SCAN_ROOT).parts[:-1]
    except ValueError:
        return Path(path).parts[:-1]


def _in_vendor_dir(path):
    """Vendored/generated trees: known names plus hidden directories (.cache, .next, ...) except CI definitions."""
    d = _rel_dirs(path)
    if d is None:
        return False
    return bool(set(d) & _VENDOR_DIRS) or any(x.startswith(".") and x not in (".github", ".circleci", ".gitlab") for x in d)


def _security_context(content, pos, window=240):
    """Math.random()/random.random() only matter when the value protects something: look for security words around the call."""
    return bool(_SECURITY_CONTEXT_RE.search(content[max(0, pos - window):pos + window]))


_CONFIG_EXTS = {".json", ".yml", ".yaml", ".conf", ".cfg", ".ini", ".toml", ".tf", ".properties"}
_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum", "composer.lock"}
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "examples", "samples", "mocks"}
_KNOWLEDGE_DIRS = {"rules", "patterns", "fp_patterns", "signatures", "docs", "doc", "detections"}
_PLACEHOLDER_PW = {"pass", "password", "passwd", "example", "test", "test123", "changeme", "secret", "x", "pw", "xxx", "none", "null", "not configured",
                   "your_password", "yourpassword", "<password>", "foo", "bar"}


def _is_test_path(path):
    d = _rel_dirs(path)
    if d is None:
        return False
    n = Path(path).name.lower()
    return bool(set(x.lower() for x in d) & _TEST_DIRS) or n.startswith("test_") or n.endswith(("_test.go", "_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js")) or n == "conftest.py"


def _is_knowledge_path(path):
    d = _rel_dirs(path)
    return bool(d is not None and set(x.lower() for x in d) & _KNOWLEDGE_DIRS)


def _real_password_literal(matched, path):
    """A hard-coded password finding needs a literal that is not a placeholder, template, regex or runtime expression, outside test files."""
    if _is_test_path(path):
        return False
    m = re.search(r"""passw\w*\s*=\s*["']([^"']*)["']""", matched, re.I)
    v = m.group(1) if m else ""
    if len(v) < 4 or v.lower() in _PLACEHOLDER_PW:
        return False
    if re.search(r"[{}()\[\]\\$<%+]", v) or v.startswith(("$", "`")):
        return False
    return True


_ALGO_CALL_RE = re.compile(r"""(?:createHash|createHmac|createCipheriv|createDecipheriv|createSign|createVerify|MessageDigest\.getInstance|Cipher\.getInstance|hashlib\.new)\(\s*['"]([A-Za-z0-9_\-/\.]+)['"]""")
_KNOWN_ALGO_RE = re.compile(r"^(?:md[45]|sha-?1|sha1|des|3des|des3|des-|rc[24]|blowfish|rsa|dsa|ecdsa|ecdh|dh|ec|ed25519|x25519|secp|aes-?(?:128|192|256)|chacha20|sha-?(?:224|256|384|512)|sha3|blake|hmac|scrypt|pbkdf2|argon)", re.I)


def audit_algorithm_names(path):
    """Never drop silently: an algorithm name passed to a crypto API that the tool cannot classify is reported as UNRECOGNIZED
    (a lesson from CBOM generators that detected a call and then omitted the algorithm because its spelling was unknown)."""
    p = Path(path)
    _set_scan_root(p)
    files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".py", ".js", ".ts", ".java", ".go", ".kt", ".cs", ".rb", ".php")]
    out = []
    for f in files[:5000]:
        if _in_vendor_dir(f) or _is_test_path(f):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for m in _ALGO_CALL_RE.finditer(text):
            name = m.group(1)
            if _KNOWN_ALGO_RE.match(name.replace("_", "-")):
                continue
            ln = text[:m.start()].count("\n") + 1
            out.append({"layer": "CODE", "sub": "ALGO-NAME", "file": str(f), "line": ln, "algorithm": name, "classification": "UNRECOGNIZED",
                        "description": f"algorithm name '{name}' passed to a crypto API is not classified by pq-audit (reported, not dropped)"})
    return out


def _is_comment_line(line, ext=""):
    s = line.strip()
    return s.startswith(("#", "//", "/*", "*", "--", ";"))


# NSA "A Digital Armor": HNDL = harvest now, decrypt later (confidentiality, key exchange / data encryption);
# TNFL = trust now, forge later (authentication: signatures, certificates, code signing). A hybrid KEX answers HNDL only.
_THREAT_BY_SUB = {"TLS": "HNDL", "TLS-PQ-GROUP": "HNDL", "X509": "TNFL", "TLS-CERT": "TNFL", "TLS-CHAIN": "TNFL", "RE-RSA": "TNFL"}


def annotate_evidence(findings, profile="general"):
    """MVP provenance: every finding says which tool/version/profile produced it, when, against which artifact (with hash for files)."""
    import hashlib
    import uuid
    scan_id = uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).isoformat()
    cache = {}
    for f in findings:
        ref = f.get("file") or f.get("host") or ""
        sha = None
        if f.get("file") and os.path.isfile(f["file"]):
            if f["file"] not in cache:
                try:
                    h = hashlib.sha256()
                    with open(f["file"], "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                    cache[f["file"]] = h.hexdigest()
                except OSError:
                    cache[f["file"]] = None
            sha = cache[f["file"]]
        ev = {"evidence_source": f"{f.get('layer', '?')}/{f.get('sub', '-')}", "last_verified": now, "evidence_ref": f"{scan_id}:{ref}",
              "tool": "pq-audit", "tool_version": TOOL_VERSION, "profile": profile}
        if sha:
            ev["artifact_sha256"] = sha
        f["evidence"] = ev
        thr = _THREAT_BY_SUB.get(f.get("sub"))
        if thr:
            f["quantum_threat"] = thr
    return scan_id


# ─── Layer 4: DEPS ──────────────────────────────────────────────────────────────

WEAK_DEPS = {
    # Python
    "pycrypto": {"risk": "BROKEN_NOW", "note": "Abandonada 2014. Usar pycryptodome."},
    "rsa": {"risk": "TRANSITION_REQUIRED", "note": "Check version >= 4.0 y usar keys >= 3072"},
    "m2crypto": {"risk": "TRANSITION_REQUIRED", "note": "Mantenimiento limitado"},
    # Node
    "crypto-js": {"risk": "TRANSITION_REQUIRED", "note": "Usar Node crypto nativo"},
    "bcrypt@0": {"risk": "BROKEN_NOW", "note": "Old vulnerable version"},
    "md5": {"risk": "BROKEN_NOW"},
    "sha1": {"risk": "BROKEN_NOW"},
}


def audit_deps(requirements_path):
    """Layer 4: dependencies with vulnerable cryptography."""
    findings = []
    p = Path(requirements_path)
    if not p.exists():
        return [{"error": f"Path not found: {requirements_path}"}]

    content = p.read_text(errors="replace")
    for dep, meta in WEAK_DEPS.items():
        if re.search(rf"\b{re.escape(dep)}\b", content, re.IGNORECASE):
            findings.append({
                "layer": "DEPS",
                "file": str(p),
                "dependency": dep,
                "risk": meta["risk"],
                "note": meta.get("note", ""),
                "description": RISK_PQ[meta["risk"]],
            })
    return findings


# ─── Layer 5: NETWORK ───────────────────────────────────────────────────────────

NETWORK_WEAK_PROTOCOLS = {
    # Protocolos clasicamente rotos
    21: ("FTP", "BROKEN_NOW", "Plaintext credentials. Usar SFTP/FTPS."),
    23: ("Telnet", "BROKEN_NOW", "Plaintext everything. Usar SSH."),
    25: ("SMTP plain", "TRANSITION_REQUIRED", "Usar SMTP+STARTTLS (587) o SMTPS (465)."),
    53: ("DNS", "TRANSITION_REQUIRED", "Sin DNSSEC + sin DoT/DoH = spoofable. Considerar DoH/DoT."),
    69: ("TFTP", "BROKEN_NOW", "No encryption. Descartar."),
    79: ("Finger", "BROKEN_NOW", "User enumeration vector."),
    80: ("HTTP", "TRANSITION_REQUIRED", "Sin TLS. Usar HTTPS."),
    109: ("POP2", "BROKEN_NOW", "Obsoleto."),
    110: ("POP3 plain", "BROKEN_NOW", "Usar POP3S (995) o IMAPS."),
    111: ("RPCbind", "TRANSITION_REQUIRED", "Vector de reconocimiento / DDoS reflection."),
    135: ("RPC DCE", "TRANSITION_REQUIRED", "Exposicion innecesaria."),
    137: ("NetBIOS-NS", "BROKEN_NOW", "Poisoning (Responder)."),
    139: ("SMB v1/NetBIOS", "BROKEN_NOW", "SMBv1 prohibido (WannaCry/EternalBlue)."),
    143: ("IMAP plain", "BROKEN_NOW", "Usar IMAPS (993)."),
    161: ("SNMP v1/v2c", "BROKEN_NOW", "Community strings plaintext."),
    389: ("LDAP plain", "BROKEN_NOW", "Usar LDAPS (636)."),
    445: ("SMB", "TRANSITION_REQUIRED", "Verificar SMBv3 + signing. No exponer publico."),
    513: ("rlogin", "BROKEN_NOW", "Deprecated for 30+ years."),
    514: ("rshell", "BROKEN_NOW", "Deprecado."),
    1433: ("MSSQL", "TRANSITION_REQUIRED", "No exponer publico. Solo via VPN + TLS."),
    3306: ("MySQL", "TRANSITION_REQUIRED", "No exponer publico."),
    3389: ("RDP", "TRANSITION_REQUIRED", "Solo via VPN + NLA + MFA. NL3 (NTLM) deprecado."),
    5432: ("PostgreSQL", "TRANSITION_REQUIRED", "No exponer publico. Usar TLS."),
    5900: ("VNC", "BROKEN_NOW", "Weak authentication. Use over VPN."),
    6379: ("Redis plain", "BROKEN_NOW", "Sin auth por default, sin TLS."),
    9200: ("Elasticsearch", "BROKEN_NOW", "Sin auth historicamente. Verificar security plugin."),
    11211: ("Memcached", "BROKEN_NOW", "Sin auth. UDP amplification DDoS."),
    27017: ("MongoDB", "BROKEN_NOW", "Historicamente sin auth."),
}


def audit_network(host, ports=None, timeout=2):
    """Layer 5: scan for weak/exposed protocols."""
    findings = []
    target_ports = ports if ports else list(NETWORK_WEAK_PROTOCOLS.keys())

    for port in target_ports:
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                service, risk, note = NETWORK_WEAK_PROTOCOLS.get(port, ("Unknown", "TRANSITION_REQUIRED", ""))
                findings.append({
                    "layer": "NETWORK",
                    "host": host,
                    "port": port,
                    "service": service,
                    "risk": risk,
                    "description": f"{service} exposed on {host}:{port}",
                    "note": note,
                })
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass  # puerto cerrado — OK
        except Exception as e:
            findings.append({"error": str(e), "host": host, "port": port})

    # IPv6 check
    try:
        addrs = socket.getaddrinfo(host, None, socket.AF_INET6)
        if addrs:
            findings.append({
                "layer": "NETWORK",
                "host": host,
                "description": "IPv6 reachable - verify same hardening as IPv4",
                "risk": "TRANSITION_REQUIRED",
            })
    except Exception:
        pass

    # IKE/IPsec (VPN) PQ considerations
    # (placeholder — requires ike-scan)
    findings.append({
        "layer": "NETWORK",
        "host": host,
        "description": "VPN IKE PQ readiness check pendiente (IKEv2 + hybrid PQ KE)",
        "risk": "SNDL_VULNERABLE",
        "note": "RFC 9370 (IKEv2 PQ hybrid KE) for VPN migration",
    })

    return findings


# ─── Layer 6: SOFTWARE (documents, executables, files) ─────────────────────────

SUSPICIOUS_FILE_EXTS = {
    # Ejecutables
    ".exe": "Windows executable — verify digital signature",
    ".dll": "Windows library — verify signature and version",
    ".msi": "Windows installer",
    ".scr": "Screen saver — vector comun malware",
    ".bat": "Batch script — inspeccionar antes de ejecutar",
    ".ps1": "PowerShell script — verify signing + ExecutionPolicy",
    ".vbs": "VBScript — a menudo malicioso",
    ".hta": "HTA — vector phishing",
    ".jar": "Java archive — verify signature",
    # Documentos con macros
    ".docm": "Word con macros — alto riesgo",
    ".xlsm": "Excel con macros — alto riesgo",
    ".pptm": "PowerPoint con macros",
    ".dotm": "Word template con macros",
    # Archivos contenedores
    ".zip": "Verificar contenido antes de abrir",
    ".rar": "RAR — verify",
    ".7z": "Compressed",
    ".iso": "Disk image — verify signature / hash",
    ".img": "Disk image",
    # PDFs — pueden contener JS
    ".pdf": "PDF — verify JS/forms/attachments",
}


def audit_software_file(path):
    """Layer 6: analyze individual file/software artifact."""
    findings = []
    p = Path(path)
    if not p.exists():
        return [{"error": f"Path not found: {path}"}]
    if not p.is_file():
        return [{"error": "Not a file"}]

    ext = p.suffix.lower()
    size = p.stat().st_size

    # Riesgo por extension
    if ext in SUSPICIOUS_FILE_EXTS:
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "extension": ext,
            "size_bytes": size,
            "description": SUSPICIOUS_FILE_EXTS[ext],
            "risk": "TRANSITION_REQUIRED",
        })

    # Hash SHA-256 (+ indicar necesidad de PQ-hardened signing)
    import hashlib
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "sha256": h.hexdigest(),
            "note": "Verificar firma digital contra este hash (cosign / sigstore / authenticode)",
            **({"risk": "TRANSITION_REQUIRED"} if ext in {".exe", ".dll", ".msi"} else {}),
        })
    except Exception as e:
        findings.append({"error": f"hash failed: {e}"})

    # Verificar firmas (exe/dll Windows, jar, rpm, deb)
    if ext in {".exe", ".dll", ".msi"}:
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "description": "Authenticode signature check — usar sigcheck / osslsigncode",
            "risk": "TRANSITION_REQUIRED",
            "note": "Migrate to PQ-hardened code signing (sigstore + ML-DSA on roadmap)",
        })

    if ext in {".pdf"}:
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "description": "PDF — inspeccionar con peepdf/pdfid para JS/forms/attachments",
            "risk": "TRANSITION_REQUIRED",
        })

    if ext in {".docm", ".xlsm", ".pptm", ".dotm"}:
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "description": "Office con macros — alto riesgo. Inspeccionar con oletools",
            "risk": "BROKEN_NOW",
        })

    # Usar file magic para detectar discrepancias
    try:
        r = subprocess.run(["file", "-b", str(p)], capture_output=True, text=True, timeout=10)
        magic = r.stdout.strip()
        findings.append({
            "layer": "SOFTWARE",
            "file": str(p),
            "file_magic": magic[:200],
        })
        # Mismatch extension vs content
        if ext in {".jpg", ".png", ".gif"} and "image" not in magic.lower():
            findings.append({
                "layer": "SOFTWARE",
                "file": str(p),
                "description": f"Extension {ext} pero contenido NO es imagen. Posible masquerade.",
                "risk": "BROKEN_NOW",
            })
    except Exception:
        pass

    return findings


# ─── Layer 7: CLOUD posture ─────────────────────────────────────────────────────

def audit_cloud_posture(config_path):
    """Layer 7: review cloud IaC configs (terraform, cloudformation, yaml) with PQ focus."""
    findings = []
    p = Path(config_path)
    if not p.exists():
        return [{"error": f"Path not found: {config_path}"}]

    cloud_patterns = [
        # TLS policies
        (r'(?i)ssl_policy.*ELBSecurityPolicy-201[0-6]', "AWS ELB TLS policy obsoleta", "BROKEN_NOW"),
        (r'(?i)(min.?tls.?version|tls_policy|ssl_policy)\s*[=:]\s*["\']?.*1\.[01]["\']?', "Min TLS 1.0/1.1 configured", "BROKEN_NOW"),
        # KMS key specs
        (r'customer_master_key_spec.*RSA_2048', "KMS RSA 2048 (SNDL)", "SNDL_VULNERABLE"),
        (r'customer_master_key_spec.*ECC_SECG_P256K1', "KMS ECC no-FIPS", "TRANSITION_REQUIRED"),
        # IAM legacy
        (r'(?i)signaturealgorithm.*sha1', "Firma SHA-1 en config", "BROKEN_NOW"),
        # S3 / Storage unencrypted
        (r'"SSEAlgorithm"\s*:\s*"?"?(?!AES256|aws:kms)', "Storage sin SSE", "BROKEN_NOW"),
        # Secrets hardcoded
        (r'(aws_access_key_id|aws_secret|password|api_key)\s*=\s*["\'][A-Za-z0-9+/=]{16,}["\']',
         "Credencial hardcoded en IaC", "BROKEN_NOW"),
        # Public S3
        (r'acl\s*=\s*["\']public-read', "S3 ACL public-read", "BROKEN_NOW"),
        # Unrestricted SG
        (r'cidr_blocks\s*=\s*\[["\']0\.0\.0\.0/0["\']\]', "SG con 0.0.0.0/0", "SNDL_VULNERABLE"),
        # Weak password policy
        (r'require_symbols\s*=\s*false', "IAM password policy sin simbolos", "TRANSITION_REQUIRED"),
        # HashiCorp Vault PKI — RSA key generation (SNDL risk)
        (r'(?i)key_type\s*=\s*["\']*rsa["\']*', "Vault PKI RSA key type (SNDL)", "SNDL_VULNERABLE"),
        (r'(?i)key_bits\s*=\s*["\']*2048["\']*', "Vault PKI RSA-2048 (SNDL)", "SNDL_VULNERABLE"),
        (r'(?i)key_bits\s*=\s*["\']*1024["\']*', "Vault PKI RSA-1024 (BROKEN)", "BROKEN_NOW"),
        # Kubernetes TLS secrets with RSA
        (r'(?i)tls\.crt.*rsa', "K8s TLS cert RSA detected", "SNDL_VULNERABLE"),
        # NGINX ingress controller TLS
        (r'(?i)ssl.protocols.*[^TLS13]TLSv1\.2.*[^TLS13]', "NGINX ingress TLS 1.2 only (SNDL)", "SNDL_VULNERABLE"),
        # cert-manager ClusterIssuer RSA
        (r'(?i)privateKey.*size.*2048', "cert-manager RSA-2048 private key", "SNDL_VULNERABLE"),
        (r'(?i)algorithm.*RSA', "cert-manager RSA algorithm", "SNDL_VULNERABLE"),
        # HashiCorp Vault Helm chart — TLS disabled by default (BROKEN_NOW)
        (r'(?i)tlsDisable\s*:\s*true', "Vault Helm: TLS disabled (no encryption in transit)", "BROKEN_NOW"),
        (r'(?i)tls_disable\s*[=:]\s*(1|true)', "Vault HCL: tls_disable=1 (plaintext listener)", "BROKEN_NOW"),
        # Vault listener with RSA cert (SNDL)
        (r'(?i)tls_cert_file.*\.crt', "Vault TLS cert configured — verify key algorithm (SNDL if RSA)", "SNDL_VULNERABLE"),
        # Vault audit log disabled
        (r'(?i)audit.*enable.*false|audit.*disabled', "Vault audit log disabled (compliance gap)", "TRANSITION_REQUIRED"),
        # Vault auto-unseal without PQC-safe KMS
        (r'(?i)awskms.*key_id\s*=', "Vault auto-unseal via AWS KMS RSA (SNDL)", "SNDL_VULNERABLE"),
        # Helm chart — no network policy (crypto traffic uncontrolled)
        (r'(?i)networkPolicy.*enabled\s*:\s*false', "Vault network policy disabled", "TRANSITION_REQUIRED"),
        # PostgreSQL / database TLS disabled
        (r'(?i)sslmode\s*=\s*disable', "PostgreSQL sslmode=disable (plaintext DB connection)", "BROKEN_NOW"),
        (r'(?i)ssl\s*=\s*(0|false|off|no)', "Database SSL disabled in connection string", "BROKEN_NOW"),
        # Kubernetes secrets — unencrypted etcd
        (r'(?i)encryptionConfig.*identity', "K8s etcd encryption: identity provider (plaintext)", "BROKEN_NOW"),
        # ArgoCD / GitOps TLS
        (r'(?i)server\.insecure\s*:\s*true', "ArgoCD server insecure mode (no TLS)", "BROKEN_NOW"),
    ]

    NON_IAC = {"package-lock.json", "package.json", "yarn.lock", "composer.lock", "Pipfile.lock", "poetry.lock", "Gemfile.lock", "cargo.lock"}
    NON_IAC_DIRS = {".terraform", "node_modules", ".git", "vendor", "__pycache__"}
    if p.is_file():
        files = [p]
    else:
        files = [
            f for f in p.rglob("*")
            if f.is_file()
            and f.suffix.lower() in {".tf", ".yaml", ".yml", ".json", ".hcl"}
            and f.name not in NON_IAC
            and not any(part in NON_IAC_DIRS for part in f.parts)
        ]
    for f in files[:500]:
        try:
            content = f.read_text(errors="replace")
        except Exception:
            continue
        for pattern, desc, risk in cloud_patterns:
            for m in re.finditer(pattern, content):
                line = content[:m.start()].count("\n") + 1
                findings.append({
                    "layer": "CLOUD",
                    "file": str(f),
                    "line": line,
                    "description": desc,
                    "risk": risk,
                    "match": m.group(0)[:100],
                })

    findings.append({
        "layer": "CLOUD",
        "note": "Complementar con cloud_analysis_dispatcher.py para audit completo (Prowler/Scout Suite)",
        "note": "Pair with cloud provider CLI (aws/az/gcloud) for complete audit",
    })
    return findings


# ─── Layer 8: LINKS / EMAILS (phishing + weak crypto) ──────────────────────────

SUSPICIOUS_URL_PATTERNS = [
    (r"http://[^/]+/(?:login|admin|signin|auth)", "Login sin HTTPS", "BROKEN_NOW"),
    (r"https?://[a-f0-9]{8,}\.[a-z]{2,6}/", "Dominio hash-like (potencial phishing)", "TRANSITION_REQUIRED"),
    (r"https?://[^/]+\.(?:tk|ml|ga|cf|gq)/", "TLD frequent phishing", "TRANSITION_REQUIRED"),
    (r"https?://[^/]+@[^/]+", "URL con @ (user redirect trick)", "BROKEN_NOW"),
    (r"data:text/html;base64,", "data URI HTML encoded", "BROKEN_NOW"),
    (r"javascript:", "javascript: URL scheme", "BROKEN_NOW"),
    (r"\.onion/", "Tor hidden service", "TRANSITION_REQUIRED"),
    # Homograph / typosquatting
    (r"https?://[^/]*[а-я][^/]*/", "Cirilico en URL (IDN homograph)", "BROKEN_NOW"),
]

EMAIL_HEADER_CHECKS = [
    # SPF / DKIM / DMARC missing
    # Replies suspicious
    # Reply-To mismatch From
]


def audit_link_or_email(target):
    """Layer 8: analyze URL, raw email, or file with links."""
    findings = []
    text = ""

    # Can be a direct URL, email file (.eml) or file with links
    if os.path.isfile(target):
        try:
            text = Path(target).read_text(errors="replace")
        except Exception as e:
            return [{"error": str(e)}]
    else:
        text = target  # URL directo

    # Scan URLs patterns
    for pattern, desc, risk in SUSPICIOUS_URL_PATTERNS:
        for m in re.finditer(pattern, text, re.IGNORECASE):
            findings.append({
                "layer": "LINK",
                "description": desc,
                "match": m.group(0)[:200],
                "risk": risk,
            })

    # Email headers (si parece .eml)
    if "From:" in text and "Subject:" in text:
        # SPF/DKIM/DMARC
        if "spf=fail" in text.lower() or "spf=softfail" in text.lower():
            findings.append({
                "layer": "LINK", "sub": "EMAIL",
                "description": "SPF fail / softfail",
                "risk": "BROKEN_NOW",
            })
        if "dkim=fail" in text.lower() or "dkim=none" in text.lower():
            findings.append({
                "layer": "LINK", "sub": "EMAIL",
                "description": "DKIM fail / none",
                "risk": "BROKEN_NOW",
            })
        if "dmarc=fail" in text.lower() or "dmarc=none" in text.lower():
            findings.append({
                "layer": "LINK", "sub": "EMAIL",
                "description": "DMARC fail / none",
                "risk": "BROKEN_NOW",
            })

        # Reply-To mismatch
        m_from = re.search(r"^From:\s*.*<([^>]+)>", text, re.MULTILINE)
        m_reply = re.search(r"^Reply-To:\s*.*<([^>]+)>", text, re.MULTILINE)
        if m_from and m_reply:
            from_domain = m_from.group(1).split("@")[-1].lower()
            reply_domain = m_reply.group(1).split("@")[-1].lower()
            if from_domain != reply_domain:
                findings.append({
                    "layer": "LINK", "sub": "EMAIL",
                    "description": f"From/Reply-To domain mismatch: {from_domain} vs {reply_domain}",
                    "risk": "BROKEN_NOW",
                })

        # SHA-1 / MD5 en DKIM
        if re.search(r"DKIM-Signature:.*a=rsa-sha1", text, re.IGNORECASE):
            findings.append({
                "layer": "LINK", "sub": "EMAIL",
                "description": "DKIM con RSA-SHA1 (deprecado)",
                "risk": "BROKEN_NOW",
            })

    return findings


# ─── Layer 10: WEB3 / DeFi ──────────────────────────────────────────────────────
# Immunefi-ready: audits off-chain endpoints of DeFi protocols.
# Scope: TLS/crypto in APIs, JWT algorithms, RPC endpoints, ECDSA in smart contracts.
# NOTE: Only run against targets IN SCOPE of the bug bounty program.
#       Do not run against mainnet contracts without explicit authorization.
#       Immunefi accepts research with PoC; does NOT accept scanner dumps.

WEB3_QUANTUM_PATTERNS = {
    # ECDSA/secp256k1 is quantum-vulnerable (Shor's algorithm breaks it)
    "secp256k1": ("SNDL_VULNERABLE", "secp256k1 — ECDSA curve used in all Ethereum/Bitcoin. Quantum-vulnerable (CNSA 2.0: migrate by 2030)"),
    "ecdsa_k1": ("SNDL_VULNERABLE", "ECDSA k1 — same as secp256k1"),
    "secp256r1": ("SNDL_VULNERABLE", "secp256r1 (P-256) — NIST curve, quantum-vulnerable per CNSA 2.0"),
    "keccak256": ("TRANSITION_REQUIRED", "Keccak-256 — used as hash in Ethereum. Quantum-resistant for collision, but vulnerable to Grover (preimage, 2^128 classical → 2^64 quantum)"),
    "sha256_hmac": ("TRANSITION_REQUIRED", "HMAC-SHA256 — weakened by Grover's algorithm (128-bit → 64-bit quantum security)"),
    "jwt_es256": ("SNDL_VULNERABLE", "JWT alg:ES256 (ECDSA P-256) — quantum-vulnerable signature algorithm in API auth"),
    "jwt_es256k": ("SNDL_VULNERABLE", "JWT alg:ES256K (ECDSA secp256k1) — quantum-vulnerable, common in Web3 auth"),
    "eth_sign": ("SNDL_VULNERABLE", "eth_sign / personal_sign — ECDSA signature scheme in Ethereum wallets"),
    "ec_recover": ("SNDL_VULNERABLE", "ecrecover() — ECDSA recovery in smart contracts, quantum-vulnerable"),
}


def audit_web3_endpoint(host: str, port: int = 443, rpc_path: str = "/") -> list:
    """
    WEB3 Layer: Audita endpoints off-chain de protocolos DeFi para vulnerabilidades
    cryptographic quantum vulnerabilities.

    Checks:
    1. TLS crypto (secp256r1 vs ML-KEM readiness)
    2. JWT algorithm in API responses (ES256/ES256K = ECDSA = quantum-vulnerable)
    3. JSON-RPC endpoint crypto exposure
    4. API headers for crypto algorithm hints
    5. CBOM generation (Cryptographic Bill of Materials)

    Immunefi scope: off-chain APIs, bridges, web UIs, oracle endpoints.
    NOT: direct on-chain calls or EVM bytecode (out of scope for this layer).
    """
    import urllib.request, urllib.error, ssl, socket, json as json_mod, datetime

    findings = []
    scheme = "https" if port in (443, 8443) else "http"
    base_url = f"{scheme}://{host}:{port}{rpc_path}"

    # 1. TLS crypto check (reuse audit_tls)
    if scheme == "https":
        tls_findings = audit_tls(host, port)
        for f in tls_findings:
            f["layer"] = "WEB3"
            f["sub"] = "TLS"
            f["immunefi_context"] = "Off-chain API TLS weakness — SNDL risk for long-lived data"
        findings.extend(tls_findings)

    # 2. Probe JSON-RPC (standard Ethereum RPC)
    rpc_payloads = [
        {"jsonrpc": "2.0", "method": "web3_clientVersion", "params": [], "id": 1},
        {"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 2},
        {"jsonrpc": "2.0", "method": "net_version", "params": [], "id": 3},
    ]
    for payload in rpc_payloads:
        try:
            data = json_mod.dumps(payload).encode()
            req = urllib.request.Request(
                base_url, data=data,
                headers={"Content-Type": "application/json", "User-Agent": "pq-audit/1.0"},
                method="POST"
            )
            ctx = ssl.create_default_context() if scheme == "https" else None
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                resp = json_mod.loads(r.read().decode("utf-8", errors="replace"))
                # Check for Ethereum RPC exposure
                if "result" in resp or "jsonrpc" in resp:
                    findings.append({
                        "layer": "WEB3", "sub": "JSON-RPC",
                        "host": host, "endpoint": base_url,
                        "method": payload["method"],
                        "risk": "SNDL_VULNERABLE",
                        "description": f"Ethereum JSON-RPC exposed: {payload['method']} → uses ECDSA secp256k1 (quantum-vulnerable)",
                        "response_preview": str(resp.get("result", "?"))[:100],
                        "immunefi_relevance": "Confirms blockchain node reachable. ECDSA signatures quantum-vulnerable per CNSA 2.0.",
                        "remediation": "Plan migration to NIST PQC signature (ML-DSA/SLH-DSA) when EIPs support it. Monitor EIP-7000s.",
                    })
                    break
        except Exception:
            pass

    # 3. Check API response headers for JWT algorithm hints
    try:
        req = urllib.request.Request(
            base_url, headers={"User-Agent": "pq-audit/1.0"}
        )
        ctx = ssl.create_default_context() if scheme == "https" else None
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            headers = dict(r.headers)
            body = r.read(4096).decode("utf-8", errors="replace")

            # Check for ECDSA/secp256 mentions in response
            for pattern, (risk, desc) in WEB3_QUANTUM_PATTERNS.items():
                if pattern.lower() in body.lower() or pattern.lower() in str(headers).lower():
                    findings.append({
                        "layer": "WEB3", "sub": "API_RESPONSE",
                        "host": host, "pattern": pattern,
                        "risk": risk, "description": desc,
                        "immunefi_relevance": "Detected in off-chain API response/headers",
                    })

            # Check for JWT in Authorization header or response
            if "eyJ" in body:
                # Decode JWT header to check algorithm
                import base64
                jwt_parts = [p for p in body.split() if p.startswith("eyJ")]
                for jwt in jwt_parts[:3]:
                    try:
                        parts = jwt.split(".")
                        if len(parts) >= 2:
                            hdr = json_mod.loads(base64.urlsafe_b64decode(parts[0] + "=="))
                            alg = hdr.get("alg", "?")
                            if alg in ("ES256", "ES256K", "ES384", "ES512"):
                                findings.append({
                                    "layer": "WEB3", "sub": "JWT_ALGORITHM",
                                    "host": host, "algorithm": alg,
                                    "risk": "SNDL_VULNERABLE",
                                    "description": f"JWT with ECDSA algorithm {alg} — quantum-vulnerable",
                                    "immunefi_relevance": "API authentication uses quantum-vulnerable ECDSA JWT",
                                    "poc_note": f"JWT header: {str(hdr)[:100]}",
                                    "remediation": "Migrate to EdDSA (Ed25519) as interim; plan ML-DSA for PQC.",
                                })
                    except Exception:
                        pass
    except Exception:
        pass

    # 4. Generate CBOM (Cryptographic Bill of Materials) for this endpoint
    cbom = {
        "target": base_url,
        "timestamp": datetime.datetime.now().isoformat(),
        "crypto_inventory": [],
        "quantum_readiness": "VULNERABLE" if findings else "UNKNOWN",
    }
    for f in findings:
        cbom["crypto_inventory"].append({
            "algorithm": f.get("pattern", f.get("sub", "?")),
            "risk_level": f.get("risk", "?"),
            "location": f"{host}:{port}",
        })
    findings.append({"layer": "WEB3", "sub": "CBOM", "cbom": cbom})

    return findings


def audit_web3_source(path: str) -> list:
    """
    WEB3 Layer (source): Detects quantum-vulnerable crypto in smart contract source code
    y off-chain code (Solidity, JavaScript, TypeScript, Python).

    Immunefi-relevant: off-chain code for bridges, oracles, APIs.
    """
    import re, json as json_mod

    findings = []
    target = Path(path)
    if not target.exists():
        return [{"error": f"Path not found: {path}"}]

    # Solidity / JavaScript / TypeScript patterns
    WEB3_CODE_PATTERNS = [
        (r"secp256k1|SECP256K1", "SNDL_VULNERABLE", "secp256k1 usage — ECDSA, quantum-vulnerable (Shor's algorithm)"),
        (r"ethers\.utils\.verifyMessage|ethers\.utils\.recoverAddress", "SNDL_VULNERABLE", "ECDSA signature verification — quantum-vulnerable"),
        (r"ecrecover\s*\(", "SNDL_VULNERABLE", "Solidity ecrecover() — ECDSA recovery, quantum-vulnerable"),
        (r"keccak256\s*\(", "TRANSITION_REQUIRED", "keccak256 — weakened by Grover's algorithm (128-bit → 64 quantum-bit)"),
        (r"web3\.eth\.accounts\.sign|signMessage\s*\(", "SNDL_VULNERABLE", "Ethereum account signing — ECDSA secp256k1"),
        (r"ecdsa\s*\.|ECDSA\s*\.", "SNDL_VULNERABLE", "ECDSA library usage — quantum-vulnerable"),
        (r"\"alg\"\s*:\s*\"ES256\"", "SNDL_VULNERABLE", "JWT ES256 hardcoded — ECDSA P-256 algorithm"),
        (r"require\s*\(\s*['\"]elliptic['\"]", "SNDL_VULNERABLE", "elliptic npm package — secp256k1 usage"),
        (r"from\s+['\"]@noble/secp256k1['\"]", "SNDL_VULNERABLE", "@noble/secp256k1 — ECDSA library"),
        (r"import\s+.*secp256k1", "SNDL_VULNERABLE", "secp256k1 import detected"),
        # Positive: PQC usage (informational)
        (r"ml-kem|mlkem|kyber|dilithium|falcon|sphincs|ml_kem|ML-KEM", "PQ_HYBRID_PRESENT", "PQC algorithm detected — good"),
    ]

    ext_include = {".sol", ".js", ".ts", ".py", ".go", ".rs", ".java"}
    files_scanned = 0

    for f in (target.rglob("*") if target.is_dir() else [target]):
        if f.suffix.lower() not in ext_include or not f.is_file():
            continue
        files_scanned += 1
        try:
            content = f.read_text(errors="replace")
            for pattern, risk, desc in WEB3_CODE_PATTERNS:
                for match in re.finditer(pattern, content, re.IGNORECASE):
                    line = content[:match.start()].count("\n") + 1
                    if risk == "PQ_HYBRID_PRESENT":
                        continue  # Skip positive findings in output (just track)
                    findings.append({
                        "layer": "WEB3", "sub": "SOURCE_CODE",
                        "file": str(f.relative_to(target) if target.is_dir() else f),
                        "line": line,
                        "pattern": match.group(0)[:50],
                        "risk": risk,
                        "description": desc,
                        "immunefi_relevance": "Off-chain code with quantum-vulnerable crypto",
                    })
        except Exception:
            pass

    return findings


# ─── Layer 9: DOCKER ────────────────────────────────────────────────────────────

def audit_docker_image(image):
    """Layer 9: scan Docker image — weak crypto labels + Docker Scout CVEs (if available)."""
    findings = []
    # Labels check
    try:
        r = subprocess.run(["docker", "inspect", image], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            data = json.loads(r.stdout)
            labels = data[0].get("Config", {}).get("Labels", {}) or {}
            for k, v in labels.items():
                if any(weak in str(v).lower() for weak in ["md5", "sha1", "rc4", "des"]):
                    findings.append({
                        "layer": "DOCKER", "image": image,
                        "field": f"label.{k}", "value": str(v)[:100],
                        "risk": "BROKEN_NOW",
                        "description": "Label referencing weak crypto algorithm",
                    })
    except Exception as e:
        findings.append({"layer": "DOCKER", "error": str(e)})

    # Docker Scout CVE scan (optional — requires docker scout plugin)
    try:
        scout = subprocess.run(
            ["docker", "scout", "cves", "--format", "sarif", image],
            capture_output=True, text=True, timeout=120,
        )
        if scout.returncode == 0 and scout.stdout.strip():
            try:
                sarif = json.loads(scout.stdout)
                for run in sarif.get("runs", []):
                    for result in run.get("results", []):
                        rule_id = result.get("ruleId", "")
                        msg = result.get("message", {}).get("text", "")
                        # Only report crypto-related CVEs
                        if any(kw in msg.lower() for kw in ["crypto", "ssl", "tls", "cipher",
                                                              "rsa", "sha", "md5", "openssl"]):
                            findings.append({
                                "layer": "DOCKER", "image": image,
                                "cve": rule_id, "description": msg[:200],
                                "risk": "SNDL_VULNERABLE",
                                "source": "docker-scout",
                            })
            except json.JSONDecodeError:
                pass
    except FileNotFoundError:
        pass  # docker scout no disponible — no es error
    except Exception:
        pass

    return findings


# ─── Plan de remediacion ───────────────────────────────────────────────────────

def build_remediation_plan(findings, profile="general"):
    """Generate a prioritized migration plan for the selected policy profile."""
    by_risk = {"BROKEN_NOW": [], "SNDL_VULNERABLE": [], "TRANSITION_REQUIRED": [], "PQ_HYBRID_MISSING": [], "PQ_PARAM_BELOW_POLICY": []}
    for f in findings:
        risk = f.get("risk", "")
        if risk in by_risk:
            by_risk[risk].append(f)
    guide = pq_guidance(profile)
    return {
        "profile": profile,
        "immediate_actions_broken": {
            "deadline": "30 days",
            "rationale": "Already broken classically. Current operational risk.",
            "count": len(by_risk["BROKEN_NOW"]),
            "items": by_risk["BROKEN_NOW"][:10],
        },
        "short_term_sndl": {
            "deadline": "6-12 months",
            "rationale": "Store-now-decrypt-later: long-lived data is exposed to a future CRQC.",
            "count": len(by_risk["SNDL_VULNERABLE"]),
            "items": by_risk["SNDL_VULNERABLE"][:10],
        },
        "medium_term_transition": {
            "deadline": "12-24 months",
            "rationale": "Move to PQ primitives or stronger classical ones before 2030.",
            "count": len(by_risk["TRANSITION_REQUIRED"]),
        },
        "parameter_level": {
            "deadline": "with each deployment",
            "rationale": "Raise parameters to the selected profile (%s): KEM %s; signature %s" % (profile, guide["kem"], guide["signature"]),
            "count": len(by_risk["PQ_PARAM_BELOW_POLICY"]),
            "items": by_risk["PQ_PARAM_BELOW_POLICY"][:10],
        },
        "hybrid_policy": {"rationale": guide["hybrid"], "count": len(by_risk["PQ_HYBRID_MISSING"])},
        "timeline": guide["timeline"],
        "crypto_agility_checklist": guide["crypto_agility_checklist"],
        "vendor_questionnaire_phases": guide["vendor_questionnaire_phases"],
        "watched_schemes": guide["watched_schemes"],
        "sources": guide["sources"],
    }


# ─── Main ──────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="pq-audit — Post-Quantum Holistic Security Audit")
    ap.add_argument("--layer", choices=["all", "crypto", "code", "system", "tls", "ssh", "cert",
                                         "deps", "docker", "network", "software", "cloud", "link",
                                         "web3"],  # NEW: DeFi/Immunefi layer
                    default="all")
    ap.add_argument("--target", default=None, help="Path / host / image segun layer")
    ap.add_argument("--host", default=None, help="Host para TLS/SSH audit")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--requirements", default=None, help="requirements.txt o package.json")
    ap.add_argument("--file", default=None, help="Archivo cert o codigo")
    ap.add_argument("--image", default=None, help="Imagen Docker")
    ap.add_argument("--output", default=None, help="JSON salida")
    ap.add_argument("--profile", choices=sorted(PQ_PROFILES), default="general",
                    help="policy profile: general (hybrid + agility) or cnsa2 (national security systems)")
    args = ap.parse_args()

    all_findings = []

    if args.layer in ("all", "crypto") and args.target:
        all_findings.extend(audit_crypto_primitives(args.target))
    if args.layer in ("all", "code") and args.target:
        all_findings.extend(audit_code(args.target))
    if args.layer in ("all", "crypto", "code") and args.target and Path(args.target).exists():
        all_findings.extend(audit_pq_params(args.target, args.profile))
        all_findings.extend(audit_algorithm_names(args.target))
    if args.layer in ("all", "system", "tls") and args.host:
        all_findings.extend(audit_tls(args.host, args.port, args.profile))
    if args.layer in ("all", "ssh") and args.host:
        all_findings.extend(audit_ssh_config(args.host, args.port))
    if args.layer in ("all", "cert", "system") and args.file:
        all_findings.extend(audit_x509_cert(args.file, args.profile))
    if args.layer in ("all", "deps") and args.requirements:
        all_findings.extend(audit_deps(args.requirements))
    if args.layer in ("all", "docker") and args.image:
        all_findings.extend(audit_docker_image(args.image))
    if args.layer in ("all", "network") and args.host:
        all_findings.extend(audit_network(args.host))
    if args.layer in ("all", "software") and args.file:
        all_findings.extend(audit_software_file(args.file))
        all_findings.extend(audit_binary_crypto(args.file))
    if args.layer in ("all", "cloud") and args.target:
        all_findings.extend(audit_cloud_posture(args.target))
    if args.layer in ("all", "link") and args.target:
        all_findings.extend(audit_link_or_email(args.target))
    # WEB3 layer — DeFi/Immunefi: off-chain endpoints + source code
    if args.layer == "web3":
        if args.host:
            all_findings.extend(audit_web3_endpoint(args.host, args.port, args.target or "/"))
        if args.target and Path(args.target).exists():
            all_findings.extend(audit_web3_source(args.target))
        if not args.host and not args.target:
            print("[!] web3 layer requires --host <api-endpoint> or --target <source-dir>")

    if not all_findings:
        print("[!] No findings. Check args (--target / --host / --requirements / --file / --image)")
        sys.exit(0)

    scan_id = annotate_evidence(all_findings, args.profile)
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope": args.layer,
        "scanner": {"name": "pq-audit", "version": TOOL_VERSION, "scan_id": scan_id},
        "summary": {
            "total_findings": len(all_findings),
            "by_risk": {r: sum(1 for f in all_findings if f.get("risk") == r) for r in RISK_PQ.keys()},
        },
        "profile": args.profile,
        "remediation_plan": build_remediation_plan(all_findings, args.profile),
        "findings": all_findings,
    }

    output = json.dumps(report, indent=2, default=str)
    if args.output:
        Path(args.output).write_text(output)
        print(f"[OK] {args.output}")
    else:
        print(output)

    # Exit code refleja severidad maxima
    if report["summary"]["by_risk"].get("BROKEN_NOW", 0) > 0:
        sys.exit(3)
    elif report["summary"]["by_risk"].get("SNDL_VULNERABLE", 0) > 0:
        sys.exit(2)
    elif report["summary"]["by_risk"].get("TRANSITION_REQUIRED", 0) > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
