# Changelog

## Unreleased

### Added
- TLS check reports CA certificates in the served chain whose key uses ECDSA P-256 (`TLS-CHAIN`, tagged `TNFL`), ahead of Chrome distrusting such chains on 2027-03-15. The server's own P-256 key is not flagged by this check.

## 2.1.0

### Added
- Policy profiles (`--profile general|cnsa2`) with parameter-level checks for ML-KEM / ML-DSA levels, pre-standard Kyber/Dilithium names, withdrawn schemes and algorithms outside the national-security suite.
- TLS 1.3 post-quantum key-exchange detection by negotiated group, and certificate analysis of the TLS leaf certificate.
- Static scan for embedded RSA public keys and post-quantum algorithm identifiers in binaries and other files.
- Evidence metadata on every finding (`evidence.*`), a `scanner` block in the report, and `HNDL` / `TNFL` threat tags.
- Source patterns for Node.js, Python `cryptography`, Go, Java and command-line key generation (`openssl req`, `ssh-keygen`), RSA/EC key-library imports, JWT/JWKS algorithms, and weak `ssl_ciphers`.
- Configuration files (`.json`, `.yml`, `.conf`, `.toml`, `.tf`, ...) are scanned by the code layer.
- Algorithm names passed to crypto APIs that cannot be classified are reported as `UNRECOGNIZED` instead of being dropped.
- Self-tests under `tests/`.
- Remediation plan with dated milestones per profile, a crypto-agility checklist and vendor-assessment phases.

### Changed
- Vendored, generated and hidden directories (`node_modules`, `.cache`, `target`, ...), test trees and lock files are skipped when scanning a directory (rules are relative to the scanned root; an explicitly named file or directory is always scanned).
- Hard-coded password findings require a real literal (placeholders, templates, regular expressions and runtime expressions are ignored); `Math.random()` / `random.random()` are reported only near security-related words.
- Documentation and rule/knowledge files that merely mention algorithms are not scanned for parameter-level findings.

### Fixed
- X.509 key-size and key-type checks did not match the output format of current OpenSSL releases and silently reported clean results.
- The TLS check looked for post-quantum algorithms in the cipher-suite name instead of the key-exchange group.
- Hashing a non-executable file no longer produces a `PQ_SAFE` verdict.
- Commented-out examples are no longer reported as usage of weak algorithms.

### Documentation
- README layer names, flags, risk tiers and output example aligned with the command line.
