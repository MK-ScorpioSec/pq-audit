# pq-audit

<p align="center">
<img src="assets/banner.png" alt="pq-audit — Post-Quantum Cryptography Audit Framework. 10 layers, NIST FIPS 203/204/205 compliance. Banner generated with AI assistance." width="100%" />
<br><sub>Banner generated with AI assistance · MK ScorpioSec</sub>
</p>

**Post-Quantum Holistic Security Audit**

[![License](https://img.shields.io/badge/License-Apache_2.0-D62828?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-2.1.0-D62828?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Security Scan](https://github.com/mk-scorpiosec/pq-audit/actions/workflows/security-scan.yml/badge.svg)](https://github.com/mk-scorpiosec/pq-audit/actions/workflows/security-scan.yml)

A multi-layer security audit framework that evaluates cryptographic posture, infrastructure configuration, and code against NIST PQC standards (FIPS 203/204/205) — from today's broken algorithms to post-quantum readiness.

*I don't hunt threats. I am the threat.*

---

## Overview

`pq-audit` examines your stack across 10 layers and classifies findings into risk tiers:

| Risk | Meaning |
|------|---------|
| `BROKEN_NOW` | Cryptography broken today (TLS 1.0/1.1, MD5, SHA-1, RSA below 2048 bits) — fix immediately |
| `SNDL_VULNERABLE` | Store Now, Decrypt Later — data safe today but harvestable for future quantum decryption (RSA, ECC, EdDSA, classical key exchange) |
| `TRANSITION_REQUIRED` | Acceptable today but should be migrated (for example TLS 1.2, AES-128) |
| `PQ_PARAM_BELOW_POLICY` | Post-quantum algorithm in use with a parameter set below the selected profile |
| `PQ_HYBRID_MISSING` | NIST-approved algorithm without a hybrid construction where the profile asks for one |
| `PQ_SAFE` | Quantum-resistant primitive in use |

### Audit Layers

| `--layer` | What It Checks |
|-------|---------------|
| `crypto` | Cryptographic primitives mentioned in files or text, and parameter-level checks for ML-KEM / ML-DSA |
| `code` | Source and configuration files (Python, JavaScript/TypeScript, Java, Go, Ruby, PHP, C#, C/C++, Rust, shell, JSON/YAML/conf) — weak hashes and ciphers, key sizes and key generation, public-key library imports, JWT/JWKS algorithms, TLS settings; unclassifiable algorithm names are reported |
| `system` (`tls`, `ssh`, `cert`) | Live TLS handshake (version, cipher, post-quantum key-exchange groups, leaf certificate, P-256 CA keys in the served chain), SSH algorithms, X.509 certificate files |
| `deps` | `requirements.txt` / `package.json` — cryptographic library risk |
| `docker` | Container images — crypto-relevant binaries and libraries |
| `network` | Weak protocols and exposed legacy services |
| `software` | File hashes, signature expectations and a static scan for embedded RSA keys and post-quantum identifiers |
| `cloud` | IaC (Terraform/YAML/JSON) — encryption flags, TLS policy, key management |
| `link` | URLs and mail headers — phishing indicators, SPF/DKIM/DMARC |
| `web3` | DeFi/blockchain off-chain components — ECDSA secp256k1, JWT ES256K, JSON-RPC endpoints |

---

## Demo

![pq-audit demo](assets/demo.gif)

---

## Installation

**Requirements**: Python 3.10+ | Zero external dependencies for core layers

```bash
# Option 1: Clone and run directly (no install needed)
git clone https://github.com/mk-scorpiosec/pq-audit.git
cd pq-audit
python3 pq_audit.py --help

# Option 2: Install optional dependencies for enhanced scanning
pip install cryptography paramiko requests  # enables more detection methods
```

**No pip install required** — `pq_audit.py` is a single-file script with zero mandatory external deps.

---

## Quick Start

```bash
# Scan source code for weak crypto
python3 pq_audit.py --layer code --target ./my-project/

# Audit TLS configuration of a live host
python3 pq_audit.py --layer tls --host example.com --port 443

# Check IaC (Terraform/CloudFormation) posture
python3 pq_audit.py --layer cloud --target ./terraform/

# NEW: Audit DeFi/blockchain off-chain endpoints (Immunefi-ready)
python3 pq_audit.py --layer web3 --host api.defi-protocol.example.com

# Run all 10 layers against a full project
python3 pq_audit.py --layer all --target ./repo/ --host myapp.example.com

# JSON output for SIEM/pipeline integration
python3 pq_audit.py --layer tls --host example.com --output findings.json

# Grade against the CNSA 2.0 profile
python3 pq_audit.py --layer tls --host example.com --profile cnsa2

# Look for embedded keys inside a binary or certificate bundle
python3 pq_audit.py --layer software --file ./artifact.bin

# Check a certificate file
python3 pq_audit.py --layer cert --file ./server.pem
```

## Example Output

```
{
  "findings": [
    {
      "layer": "SYSTEM",
      "risk": "BROKEN_NOW",
      "description": "TLS 1.0/1.1 enabled — broken by classical standards today",
      "file": "azure/app_service.tf",
      "line": 29
    },
    {
      "layer": "WEB3",
      "risk": "SNDL_VULNERABLE",
      "description": "secp256k1 — ECDSA curve used in Ethereum. Quantum-vulnerable (CNSA 2.0: migrate by 2030)",
      "immunefi_relevance": "Off-chain API with quantum-vulnerable ECDSA signatures"
    }
  ],
  "remediation_plan": {
    "immediate_actions_broken": { "deadline": "30 days", "count": 1 },
    "short_term_sndl": { "deadline": "6-12 months", "count": 1 }
  }
}
```

---

## Usage

```bash
# Scan source code
python3 pq_audit.py --layer code --target ./src

# Scan Terraform IaC
python3 pq_audit.py --layer cloud --target ./terraform

# Audit a live TLS endpoint
python3 pq_audit.py --layer tls --host example.com --port 443 --profile general

# Full audit with a JSON report
python3 pq_audit.py --layer all --target . --host example.com --output report.json
```

Exit codes: `3` when `BROKEN_NOW` findings exist, `2` for `SNDL_VULNERABLE`, `1` for `TRANSITION_REQUIRED`, `0` otherwise — usable as a CI gate.

---

## Output

```json
{
  "timestamp": "2026-12-04T00:00:00+00:00",
  "scope": "tls",
  "scanner": { "name": "pq-audit", "version": "2.1.0", "scan_id": "a1b2c3d4e5f6" },
  "profile": "general",
  "summary": { "total_findings": 2, "by_risk": { "SNDL_VULNERABLE": 1, "PQ_SAFE": 1 } },
  "remediation_plan": { "profile": "general", "short_term_sndl": { "deadline": "6-12 months", "count": 1 } },
  "findings": [
    {
      "layer": "SYSTEM",
      "sub": "TLS-CERT",
      "host": "example.com:443",
      "description": "RSA key 2048-bit: quantum-vulnerable",
      "risk": "SNDL_VULNERABLE",
      "quantum_threat": "TNFL",
      "evidence": {
        "evidence_source": "SYSTEM/TLS-CERT",
        "last_verified": "2026-12-04T00:00:00+00:00",
        "evidence_ref": "a1b2c3d4e5f6:example.com:443",
        "tool": "pq-audit",
        "tool_version": "2.1.0",
        "profile": "general"
      }
    }
  ]
}
```

---

## FP Triage Pipeline

`triage.py` — validate findings against a RAG knowledge base before reporting:

```bash
# Scan
python3 pq_audit.py --layer cloud --target ./terraform --output findings.json

# Triage: classify each finding as TRUE_POSITIVE / NEEDS_REVIEW / LIKELY_FP
python3 triage.py --input findings.json --output triage_report.json --context ./terraform
```

The triage pipeline uses semantic search against a local Qdrant knowledge base to corroborate findings. Context-aware: `/test/`, `/demo/`, `/lab/` paths score as LIKELY_FP; `/prod/`, `/main/`, cloud provider paths score as TRUE_POSITIVE.

---

## Research

**Series #1 — TerraGoat** ([bridgecrewio/terragoat](https://github.com/bridgecrewio/terragoat)): 4 pq-audit findings on Bridgecrew's deliberately vulnerable Terraform repo. Trivy found 243 findings on the same codebase — zero crypto/TLS overlap. Results: [mk-scorpiosec/research](https://github.com/mk-scorpiosec/research).

---

## NIST Alignment

| Standard | Coverage |
|----------|---------|
| NIST FIPS 203 (ML-KEM / Kyber) | Key encapsulation readiness check |
| NIST FIPS 204 (ML-DSA / Dilithium) | Digital signature algorithm audit |
| NIST FIPS 205 (SLH-DSA / SPHINCS+) | Hash-based signature detection |
| NIST SP 800-131A | Deprecated algorithm identification |
| DORA / NIS2 | Cryptographic control gap analysis |
| NSA CNSA 2.0 (CNSSP 15) | `cnsa2` policy profile: algorithm, parameter and timeline checks |
| IETF RFC 10024 | Hybrid key agreement for TLS 1.3 (`general` profile) |

---

## Policy Profiles

pq-audit grades findings against a policy profile (`--profile`, default `general`):

| Profile | Key establishment | Signatures | Hybrid guidance |
|---------|-------------------|------------|-----------------|
| `general` | `X25519MLKEM768` hybrid today (IETF RFC 10024), highest ML-KEM level the application supports | ML-DSA at the highest supported level | Recommended, with crypto-agility so a scheme can be replaced quickly |
| `cnsa2` | ML-KEM-1024 (FIPS 203) | ML-DSA-87 (FIPS 204); LMS or XMSS for firmware/software signing (HSS and XMSS^MT are not allowed); SLH-DSA and EdDSA are not approved | Not required; only hybrids specified by NSA count as CNSA 2.0 compliant |

```bash
# TLS 1.3 key exchange is detected by negotiated group (needs a local OpenSSL with PQ groups, 3.5+; otherwise the result is "inconclusive")
python3 pq_audit.py --layer tls --host example.com --profile cnsa2

# Parameter-level scan of source/config: ML-KEM-512/768 or ML-DSA-44/65 below the profile, pre-standard Kyber/Dilithium names, withdrawn schemes
python3 pq_audit.py --layer crypto --target ./src --profile cnsa2
```

The remediation plan carries the selected profile, dated milestones (for `cnsa2`), a crypto-agility checklist and the phases of the joint ASD ACSC / CISA / NSA vendor-assessment questionnaire.

## Threat Model Tags and Evidence Metadata

Findings that concern key exchange and data encryption are tagged `HNDL` (harvest now, decrypt later); findings about certificates, signatures and code signing are tagged `TNFL` (trust now, forge later). A hybrid key exchange addresses HNDL only: a server with a hybrid key exchange and an RSA certificate is reported on both counts.

Every finding carries minimal provenance so results can be traced and compared across runs and tools:

| Field | Meaning |
|-------|---------|
| `evidence.evidence_source` | Layer and sub-check that produced the finding |
| `evidence.last_verified` | UTC timestamp of the observation |
| `evidence.evidence_ref` | Scan id plus the artifact reference (file path or `host:port`) |
| `evidence.artifact_sha256` | SHA-256 of the analysed file, when the artifact is a file |
| `evidence.tool`, `evidence.tool_version`, `evidence.profile` | Scanner identity, version and policy profile |

The report also contains a `scanner` block (`name`, `version`, `scan_id`). Hashes of the evidence artifacts are recorded; signing them and multi-source reconciliation are intentionally left for later versions.

## Self-Tests

```bash
python3 tests/selftest_pq_profiles.py   # profiles, parameter checks, TLS group detection (local servers on 127.0.0.1 only)
python3 tests/selftest_pq_v21.py        # certificates, embedded-key scan, source patterns, evidence metadata
```

Sources used for the profiles: NSA "Immediate Actions to Push Toward Post-Quantum" (Dec 2026), NSA "CNSA Suite 2.0 and Quantum Computing FAQ" v2.2 (Oct 2026), the ASD ACSC / CISA / NSA "Post-quantum questions to ask your vendors" (2026), and public discussion of the CIRG assessment of the December 2026 lattice results (hybrids, highest security level, crypto-agility).

---

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

## AI-assisted development

This project is built by MK ScorpioSec together with an AI development partner (Claude, by Anthropic). Commits made with its assistance carry a `Co-Authored-By: Claude` trailer; a few earlier commits, such as repository clean-ups, do not. All changes are reviewed and approved by the maintainer before they are merged.

## License

Apache 2.0 — see [LICENSE](LICENSE).

---

<div align="center">
<sub>MK ScorpioSec — AI-Native Security Operations</sub>
</div>
