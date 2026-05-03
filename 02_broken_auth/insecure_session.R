# =============================================================================
# FILE: 02_broken_auth/insecure_session.R
#
# VULNERABILITY CATEGORY: Broken Authentication / Session Management (CWE-384, CWE-307, CWE-208)
# OWASP TOP 10: A07:2021 - Identification and Authentication Failures
#
# DESCRIPTION:
#   Insecure session management exposes authenticated user sessions to
#   hijacking, prediction, and fixation attacks. Common R-specific issues
#   include using predictable values (timestamps, sequential integers) as
#   session tokens, failing to regenerate session IDs after authentication,
#   and using non-constant-time string comparison for secret values.
#
#   Timing attacks (CWE-208) exploit the fact that standard equality checks
#   (==) return early on the first mismatched character. This leaks information
#   about the correct value through measurable timing differences.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-24: Predictable session token generated from timestamp + user ID
#   VULN-25: Session fixation — session ID not regenerated after login
#   VULN-26: Timing attack via non-constant-time password comparison
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/384.html
#   https://cwe.mitre.org/data/definitions/208.html
#   https://owasp.org/www-community/attacks/Session_fixation
# =============================================================================


# In-memory session store (simplified)
session_store <- new.env(hash = TRUE, parent = emptyenv())


# -----------------------------------------------------------------------------
# VULN-24: Predictable session token generated from timestamp + user ID
#
# The session token is derived from the current Unix timestamp and the user ID.
# An attacker who knows approximately when a victim logged in can enumerate
# a small set of candidate tokens and brute-force the session.
# Additionally, paste0() produces a non-random, guessable string.
# FIX: Use a cryptographically secure random token:
#   openssl::rand_bytes(32) |> openssl::base64_encode()
# or the sodium package's randombytes().
# -----------------------------------------------------------------------------
create_session <- function(user_id) {
  # VULNERABLE: token derived from predictable inputs (timestamp + user ID)
  timestamp  <- as.integer(Sys.time())
  token      <- paste0(user_id, "_", timestamp)   # INSECURE: predictable token

  session_store[[token]] <- list(
    user_id    = user_id,
    created_at = timestamp,
    data       = list()
  )
  token
}

# An attacker observing that the victim logged in at ~epoch 1714800000 can
# enumerate: for t in (1714799990..1714800010): try token "42_<t>"


# -----------------------------------------------------------------------------
# VULN-25: Session fixation — session ID not regenerated after login
#
# Session fixation occurs when the application uses a session ID that was
# created BEFORE the user authenticated. An attacker can:
#   1. Obtain a pre-auth session ID (e.g., from the login page)
#   2. Trick the victim into authenticating with that session ID
#   3. Use the same session ID to hijack the now-authenticated session
#
# FIX: Always call a function to regenerate/replace the session ID upon
#      successful authentication.
# -----------------------------------------------------------------------------
pre_auth_session <- function() {
  # Pre-authentication session (e.g., for storing cart items)
  session_id <- paste0("anon_", as.integer(Sys.time()))
  session_store[[session_id]] <- list(user_id = NULL, authenticated = FALSE)
  session_id
}

authenticate_user <- function(session_id, username, password) {
  # Dummy credential check
  valid_credentials <- list(admin = "password123")

  if (!is.null(valid_credentials[[username]]) &&
      valid_credentials[[username]] == password) {

    # VULNERABLE: reusing the same session_id after authentication
    # Should instead: delete old session, create new session with new ID
    session_store[[session_id]]$user_id       <- username
    session_store[[session_id]]$authenticated <- TRUE

    return(session_id)   # Returns the SAME (potentially attacker-known) ID
  }
  NULL
}


# -----------------------------------------------------------------------------
# VULN-26: Timing attack via non-constant-time password/token comparison
#
# R's == operator (and identical()) performs an early-exit comparison: it
# returns FALSE as soon as it finds the first differing character. This leaks
# information about how many leading characters are correct, enabling an
# attacker to guess secrets byte-by-byte by measuring response times.
# This is particularly dangerous for HMAC signature verification or API key
# comparison where the secret length is fixed and known.
#
# FIX: Use a constant-time comparison function such as:
#   sodium::memcmp() or openssl's HMAC verification functions.
# -----------------------------------------------------------------------------
verify_api_key <- function(provided_key) {
  # VULNERABLE: standard == comparison leaks timing information
  expected_key <- Sys.getenv("API_SECRET_KEY", unset = "fallback-insecure-key")

  # This comparison returns FALSE faster when provided_key diverges early
  if (provided_key == expected_key) {   # TIMING ATTACK VULNERABILITY
    return(TRUE)
  }
  FALSE
}

verify_hmac_signature <- function(message, provided_signature) {
  # VULNERABLE: identical() is also not constant-time safe for secrets
  expected_signature <- digest::hmac(
    key    = "hardcoded_secret_also_bad",
    object = message,
    algo   = "sha256"
  )
  identical(provided_signature, expected_signature)   # TIMING ATTACK VULNERABILITY
}
