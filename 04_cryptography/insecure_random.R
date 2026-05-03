# =============================================================================
# FILE: 04_cryptography/insecure_random.R
#
# VULNERABILITY CATEGORY: Use of Insufficiently Random Values (CWE-330, CWE-338)
# OWASP TOP 10: A02:2021 - Cryptographic Failures
#
# DESCRIPTION:
#   Cryptographic operations require unpredictable random values. R's built-in
#   random number functions (sample(), runif(), rnorm(), set.seed()) are
#   Pseudo-Random Number Generators (PRNGs) using the Mersenne Twister
#   algorithm. The Mersenne Twister:
#     - Is NOT cryptographically secure
#     - Produces predictable output if the seed is known or guessable
#     - Can have its full internal state recovered after observing 624
#       consecutive 32-bit outputs
#
#   Using these functions for security-sensitive values (session tokens,
#   CSRF tokens, password reset tokens, OTPs, encryption keys) allows
#   an attacker who observes some outputs or knows the seed to predict
#   all past and future outputs.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-39: sample() used to generate a session token
#   VULN-40: set.seed() with predictable seed before generating a security token
#   VULN-41: runif() used to generate a password reset token
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/330.html
#   https://cwe.mitre.org/data/definitions/338.html
#   https://owasp.org/www-community/vulnerabilities/Insecure_Randomness
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-39: sample() used to generate a session token
#
# sample() uses the Mersenne Twister PRNG which is not cryptographically
# secure. The output is predictable if the seed state is known.
# Additionally, the character space and length may be too small for the
# required entropy (26^32 ≈ 2^45, far below the 128-bit security minimum).
# FIX: Use openssl::rand_bytes(32) for cryptographically random bytes, then
#      encode to hex or base64 for use as a token string.
# -----------------------------------------------------------------------------
generate_session_token_insecure <- function() {
  # VULNERABLE: sample() is not a CSPRNG
  chars  <- c(letters, LETTERS, 0:9)
  token  <- paste0(sample(chars, 32, replace = TRUE), collapse = "")   # INSECURE
  token
}

# Also vulnerable: using Sys.time() as implicit seed influence
generate_session_token_with_time <- function(user_id) {
  # VULNERABLE: token derived from predictable time-based seed
  set.seed(as.integer(Sys.time()) + user_id)
  paste0(sample(c(letters, 0:9), 24, replace = TRUE), collapse = "")  # INSECURE
}


# -----------------------------------------------------------------------------
# VULN-40: set.seed() with predictable seed before generating security token
#
# Explicitly seeding the PRNG with a predictable value (timestamp, user ID,
# constant) makes all subsequent random outputs fully deterministic and
# reproducible. An attacker who knows or guesses the seed value can reproduce
# the exact sequence of tokens generated.
# FIX: Do not use set.seed() anywhere in security-sensitive code paths.
#      Use openssl::rand_bytes() which draws from the OS CSPRNG (/dev/urandom).
# -----------------------------------------------------------------------------
generate_otp <- function(user_id) {
  # VULNERABLE: seeded with predictable value; OTP is deterministic
  set.seed(user_id)   # INSECURE: attacker knowing user_id can predict OTP
  otp <- paste0(sample(0:9, 6, replace = TRUE), collapse = "")
  otp
}

initialize_crypto_with_fixed_seed <- function() {
  # VULNERABLE: fixed seed makes all subsequent random output predictable
  set.seed(42)   # INSECURE: hardcoded seed destroys all randomness
  key <- paste0(as.hexmode(sample(0:255, 32, replace = TRUE)), collapse = "")
  key
}


# -----------------------------------------------------------------------------
# VULN-41: runif() used to generate a password reset token
#
# runif() generates uniformly distributed floats using Mersenne Twister.
# Using floating-point values as security tokens has additional problems:
#   - Floating-point precision limits the actual number of distinct values
#   - The PRNG state can be reconstructed from observed outputs
#   - Truncating to integer reduces entropy further
# FIX: Use openssl::rand_bytes(n) for token generation. For human-readable
#      tokens, encode the random bytes with base64url or hex.
# -----------------------------------------------------------------------------
generate_password_reset_token <- function() {
  # VULNERABLE: runif() PRNG used for security-critical token
  raw_token   <- runif(1, min = 1e9, max = 1e10 - 1)   # INSECURE
  token_str   <- as.character(as.integer(raw_token))
  token_str
}

generate_csrf_token <- function(session_id) {
  # VULNERABLE: CSRF token based on non-CSPRNG with user-influenced seed
  set.seed(nchar(session_id) * 31337)   # INSECURE seed
  token <- paste0(format(runif(4, 0, 65535), scientific = FALSE), collapse = "-")  # INSECURE
  token
}
