# =============================================================================
# FILE: 04_cryptography/weak_crypto.R
#
# VULNERABILITY CATEGORY: Use of Weak / Broken Cryptographic Algorithm (CWE-327, CWE-328)
# OWASP TOP 10: A02:2021 - Cryptographic Failures
#
# DESCRIPTION:
#   Using cryptographically broken or weak algorithms provides a false sense
#   of security. Broken algorithms are those for which practical attacks exist;
#   weak algorithms are those with insufficient key sizes or structural flaws.
#
#   Common weak algorithms encountered in R code:
#     - MD5 (CWE-328): Broken, collision attacks in seconds, not suitable for
#       any security purpose including checksums of security-relevant data.
#     - SHA-1 (CWE-328): Broken for collision resistance (SHAttered attack).
#       Not suitable for password hashing, certificate signing, or HMAC with
#       security requirements.
#     - DES: 56-bit key, brute-forceable in hours with modern hardware.
#     - ECB mode: Deterministic, patterns in plaintext are visible in ciphertext.
#       The "ECB penguin" demonstrates this graphically.
#     - Static/hardcoded IV: IVs must be random and unique per encryption.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-34: MD5 used for password hashing
#   VULN-35: SHA-1 used for password hashing
#   VULN-36: DES encryption used for data protection
#   VULN-37: Hardcoded IV (Initialization Vector) for AES encryption
#   VULN-38: AES ECB mode used (deterministic, leaks plaintext patterns)
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/327.html
#   https://cwe.mitre.org/data/definitions/328.html
#   https://owasp.org/www-community/vulnerabilities/Insufficient_Session-ID_Length
# =============================================================================

library(digest)
library(openssl)


# -----------------------------------------------------------------------------
# VULN-34: MD5 used for password hashing
#
# MD5 produces a 128-bit hash. It is:
#   - Not designed for password hashing (no salt, no work factor)
#   - Broken for collision resistance
#   - Crackable with rainbow tables or GPU brute force in seconds
# FIX: Use a password-specific KDF: bcrypt (sodium::password_store),
#      scrypt, or Argon2id.
# -----------------------------------------------------------------------------
hash_password_md5 <- function(password) {
  # VULNERABLE: MD5 is broken and unsuitable for password hashing
  digest(password, algo = "md5")
}

verify_password_md5 <- function(password, stored_hash) {
  digest(password, algo = "md5") == stored_hash   # also has timing issue
}


# -----------------------------------------------------------------------------
# VULN-35: SHA-1 used for password hashing
#
# SHA-1 is a general-purpose hash, not a password hashing function. It:
#   - Lacks salt (same password always produces same hash → rainbow tables)
#   - Lacks work factor (millions of attempts per second on a GPU)
#   - Is broken for collision resistance (SHAttered, 2017)
# FIX: Use bcrypt, scrypt, or Argon2id for password hashing.
# -----------------------------------------------------------------------------
hash_password_sha1 <- function(password) {
  # VULNERABLE: SHA-1 is insufficient for password hashing
  digest(password, algo = "sha1")
}

store_user_password <- function(username, password) {
  list(
    username      = username,
    password_hash = digest(password, algo = "sha1")   # VULNERABLE
  )
}


# -----------------------------------------------------------------------------
# VULN-36: DES encryption used for data protection
#
# DES uses a 56-bit effective key length, which is trivially brute-forced
# with modern hardware (fully broken by the EFF's Deep Crack in 1998 in < 23h).
# Triple-DES (3DES) is deprecated as of 2023 (NIST SP 800-131A Rev.2).
# FIX: Use AES-256-GCM (authenticated encryption) via the openssl package.
# -----------------------------------------------------------------------------
encrypt_sensitive_field_des <- function(plaintext) {
  # VULNERABLE: DES with a short hardcoded key
  key <- chartr("", "", "mysecret")   # 8-byte DES key — BOTH HARDCODED AND WEAK
  # openssl does not expose DES directly in modern versions (it's deprecated),
  # but older R crypto packages (e.g., digest, PKI) may still allow DES.
  # Represented here as the pattern that SAST should flag:
  cipher <- openssl::aes_cbc_encrypt(   # Even if replaced with AES, ECB below shows the issue
    charToRaw(plaintext),
    key = openssl::sha256(charToRaw(key))   # Weak key derivation, no salt
  )
  cipher
}


# -----------------------------------------------------------------------------
# VULN-37: Hardcoded IV (Initialization Vector) for AES encryption
#
# The IV for AES-CBC must be random and unique for each encryption operation.
# A hardcoded, static IV means:
#   - The same plaintext always produces the same ciphertext
#   - An attacker who obtains two ciphertexts encrypted with the same key
#     and IV can XOR them to recover information about the plaintexts
#   - This breaks semantic security (IND-CPA)
# FIX: Generate a fresh random IV for each encryption:
#   iv <- openssl::rand_bytes(16)
#   Store and transmit the IV alongside the ciphertext.
# -----------------------------------------------------------------------------
encrypt_with_static_iv <- function(plaintext, key_hex) {
  key <- openssl::base64_decode(key_hex)

  # VULNERABLE: hardcoded static IV — never changes
  static_iv <- as.raw(c(0x00, 0x01, 0x02, 0x03,
                         0x04, 0x05, 0x06, 0x07,
                         0x08, 0x09, 0x0A, 0x0B,
                         0x0C, 0x0D, 0x0E, 0x0F))   # HARDCODED IV

  openssl::aes_cbc_encrypt(charToRaw(plaintext), key = key, iv = static_iv)
}


# -----------------------------------------------------------------------------
# VULN-38: AES ECB mode used (deterministic, leaks plaintext structure)
#
# ECB (Electronic Codebook) mode encrypts each 16-byte block independently
# with the same key and no IV. Identical plaintext blocks produce identical
# ciphertext blocks, revealing patterns in the data. This completely breaks
# confidentiality for structured or repetitive data.
# FIX: Use AES-GCM (authenticated encryption) or at minimum AES-CBC with
#      a random IV and a separate authentication tag (Encrypt-then-MAC).
# -----------------------------------------------------------------------------
encrypt_ecb_mode <- function(plaintext_blocks, key) {
  # VULNERABLE: ECB mode — patterns in plaintext visible in ciphertext
  # openssl::aes_ecb_encrypt is the direct vulnerable call
  encrypted_blocks <- lapply(plaintext_blocks, function(block) {
    openssl::aes_ecb_encrypt(charToRaw(block), key = key)
  })
  encrypted_blocks
}
