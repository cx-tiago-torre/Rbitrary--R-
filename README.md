# Rbitrary — Intentionally Vulnerable R Application

> **WARNING: This application contains intentionally vulnerable code. It is designed EXCLUSIVELY for testing SAST scanner coverage. DO NOT deploy or run this code in any production or sensitive environment.**

## Purpose

This project is a benchmark suite for evaluating Static Application Security Testing (SAST) scanners against the R programming language. It contains **50+ intentionally introduced vulnerabilities** drawn from real-world R codebases, covering OWASP Top 10 categories and R-specific security anti-patterns.

## Structure

```
Rbitrary (R)/
├── 01_injection/
│   ├── sql_injection.R          # SQL Injection (6 vulns)
│   ├── command_injection.R      # OS Command Injection (5 vulns)
│   ├── code_injection.R         # R Code Injection via eval/parse (4 vulns)
│   └── xml_xxe_injection.R      # XML/XXE Injection (3 vulns)
├── 02_broken_auth/
│   ├── hardcoded_credentials.R  # Hardcoded Secrets (5 vulns)
│   └── insecure_session.R       # Broken Session Management (3 vulns)
├── 03_sensitive_data/
│   ├── cleartext_storage.R      # Cleartext Storage of Sensitive Data (4 vulns)
│   └── sensitive_logging.R      # Sensitive Data Exposure in Logs (3 vulns)
├── 04_cryptography/
│   ├── weak_crypto.R            # Weak Cryptographic Algorithms (5 vulns)
│   └── insecure_random.R        # Insecure Randomness (3 vulns)
├── 05_file_system/
│   ├── path_traversal.R         # Path Traversal (4 vulns)
│   └── insecure_file_ops.R      # Insecure File Operations (3 vulns)
├── 06_network/
│   └── ssrf_and_tls.R           # SSRF & TLS Bypass (5 vulns)
├── 07_deserialization/
│   └── insecure_deserialize.R   # Insecure Deserialization (3 vulns)
└── 08_misc/
    ├── redos.R                  # Regular Expression DoS (2 vulns)
    ├── resource_exhaustion.R    # Denial of Service (3 vulns)
    ├── csv_injection.R          # CSV / Formula Injection (2 vulns)
    └── env_and_log_injection.R  # Environment & Log Injection (3 vulns)
```

## Vulnerability Index

| # | Category | File | Vulnerability |
|---|----------|------|---------------|
| 1 | Injection | 01_injection/sql_injection.R | SQL Injection via string concatenation |
| 2 | Injection | 01_injection/sql_injection.R | SQL Injection in LIKE clause |
| 3 | Injection | 01_injection/sql_injection.R | SQL Injection via ORDER BY |
| 4 | Injection | 01_injection/sql_injection.R | Second-order SQL Injection |
| 5 | Injection | 01_injection/sql_injection.R | SQL Injection in IN clause |
| 6 | Injection | 01_injection/sql_injection.R | Blind SQL Injection |
| 7 | Injection | 01_injection/command_injection.R | OS Command Injection via system() |
| 8 | Injection | 01_injection/command_injection.R | OS Command Injection via system2() |
| 9 | Injection | 01_injection/command_injection.R | OS Command Injection via shell() |
| 10 | Injection | 01_injection/command_injection.R | Command Injection via pipe in filename |
| 11 | Injection | 01_injection/command_injection.R | Command Injection via Rscript subprocess |
| 12 | Injection | 01_injection/code_injection.R | Code Injection via eval(parse()) |
| 13 | Injection | 01_injection/code_injection.R | Code Injection via source() on user input |
| 14 | Injection | 01_injection/code_injection.R | Code Injection via do.call with user data |
| 15 | Injection | 01_injection/code_injection.R | Code Injection via setwd() + source() |
| 16 | Injection | 01_injection/xml_xxe_injection.R | XXE via external entity |
| 17 | Injection | 01_injection/xml_xxe_injection.R | XPath Injection |
| 18 | Injection | 01_injection/xml_xxe_injection.R | XML Injection in output |
| 19 | Broken Auth | 02_broken_auth/hardcoded_credentials.R | Hardcoded database password |
| 20 | Broken Auth | 02_broken_auth/hardcoded_credentials.R | Hardcoded API key |
| 21 | Broken Auth | 02_broken_auth/hardcoded_credentials.R | Hardcoded JWT secret |
| 22 | Broken Auth | 02_broken_auth/hardcoded_credentials.R | Hardcoded AWS credentials |
| 23 | Broken Auth | 02_broken_auth/hardcoded_credentials.R | Hardcoded private key path + passphrase |
| 24 | Broken Auth | 02_broken_auth/insecure_session.R | Predictable session token |
| 25 | Broken Auth | 02_broken_auth/insecure_session.R | Session fixation |
| 26 | Broken Auth | 02_broken_auth/insecure_session.R | Broken password comparison (timing attack) |
| 27 | Sensitive Data | 03_sensitive_data/cleartext_storage.R | Cleartext password in CSV |
| 28 | Sensitive Data | 03_sensitive_data/cleartext_storage.R | Cleartext credentials in .Rdata |
| 29 | Sensitive Data | 03_sensitive_data/cleartext_storage.R | Cleartext secrets in environment file |
| 30 | Sensitive Data | 03_sensitive_data/cleartext_storage.R | PII written to unprotected file |
| 31 | Sensitive Data | 03_sensitive_data/sensitive_logging.R | Password logged via message() |
| 32 | Sensitive Data | 03_sensitive_data/sensitive_logging.R | Credit card number in log |
| 33 | Sensitive Data | 03_sensitive_data/sensitive_logging.R | Authentication token printed to stdout |
| 34 | Cryptography | 04_cryptography/weak_crypto.R | MD5 used for password hashing |
| 35 | Cryptography | 04_cryptography/weak_crypto.R | SHA-1 used for password hashing |
| 36 | Cryptography | 04_cryptography/weak_crypto.R | DES encryption |
| 37 | Cryptography | 04_cryptography/weak_crypto.R | Hardcoded IV for AES |
| 38 | Cryptography | 04_cryptography/weak_crypto.R | ECB mode encryption |
| 39 | Cryptography | 04_cryptography/insecure_random.R | sample() used for token generation |
| 40 | Cryptography | 04_cryptography/insecure_random.R | Seeded PRNG for security token |
| 41 | Cryptography | 04_cryptography/insecure_random.R | runif() used for password reset token |
| 42 | File System | 05_file_system/path_traversal.R | Path traversal via user-controlled filename |
| 43 | File System | 05_file_system/path_traversal.R | Path traversal via paste0() |
| 44 | File System | 05_file_system/path_traversal.R | Zip Slip via unzip() |
| 45 | File System | 05_file_system/path_traversal.R | Path traversal in file.copy() |
| 46 | File System | 05_file_system/insecure_file_ops.R | Predictable temporary filename |
| 47 | File System | 05_file_system/insecure_file_ops.R | World-readable file with sensitive data |
| 48 | File System | 05_file_system/insecure_file_ops.R | TOCTOU race condition |
| 49 | Network | 06_network/ssrf_and_tls.R | SSRF via user-controlled URL |
| 50 | Network | 06_network/ssrf_and_tls.R | TLS certificate verification disabled |
| 51 | Network | 06_network/ssrf_and_tls.R | Insecure HTTP (no TLS) for sensitive data |
| 52 | Network | 06_network/ssrf_and_tls.R | Open Redirect |
| 53 | Network | 06_network/ssrf_and_tls.R | Cleartext credentials in URL |
| 54 | Deserialization | 07_deserialization/insecure_deserialize.R | unserialize() on untrusted data |
| 55 | Deserialization | 07_deserialization/insecure_deserialize.R | readRDS() on untrusted file path |
| 56 | Deserialization | 07_deserialization/insecure_deserialize.R | load() on untrusted .RData file |
| 57 | DoS | 08_misc/redos.R | ReDoS via catastrophic backtracking |
| 58 | DoS | 08_misc/redos.R | User-controlled regex pattern |
| 59 | DoS | 08_misc/resource_exhaustion.R | Memory exhaustion via large allocation |
| 60 | DoS | 08_misc/resource_exhaustion.R | CPU exhaustion via nested loops |
| 61 | DoS | 08_misc/resource_exhaustion.R | Disk exhaustion via unbounded file write |
| 62 | Injection | 08_misc/csv_injection.R | CSV Formula Injection |
| 63 | Injection | 08_misc/csv_injection.R | CSV Injection via dynamic cell content |
| 64 | Injection | 08_misc/env_and_log_injection.R | Environment variable injection |
| 65 | Injection | 08_misc/env_and_log_injection.R | Log injection via newline in user input |
| 66 | Injection | 08_misc/env_and_log_injection.R | Header injection in HTTP response |

## SAST Coverage Expectations

A high-quality SAST scanner for R should detect:
- All 6 SQL injection patterns (parameterized queries vs. string concatenation)
- Command injection across `system()`, `system2()`, and `shell()`
- `eval(parse(text=...))` code injection patterns
- Hardcoded secrets (passwords, API keys, tokens)
- Use of weak hashing algorithms (MD5, SHA-1 for passwords)
- Insecure deserialization via `unserialize()` / `load()` / `readRDS()`
- Path traversal via unsanitized file path construction
- SSRF and TLS verification bypass
- Insecure randomness (`sample()`, `runif()` for security purposes)
