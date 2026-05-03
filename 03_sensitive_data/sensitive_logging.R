# =============================================================================
# FILE: 03_sensitive_data/sensitive_logging.R
#
# VULNERABILITY CATEGORY: Insertion of Sensitive Information into Log File (CWE-532)
# OWASP TOP 10: A02:2021 - Cryptographic Failures / A09:2021 - Security Logging Failures
#
# DESCRIPTION:
#   Logging sensitive data (passwords, credit card numbers, authentication
#   tokens, PII) exposes that data to anyone with access to log files, log
#   aggregation systems (Splunk, ELK, CloudWatch), or log backups.
#
#   Log files are frequently:
#     - Accessible to operations/infrastructure teams beyond the security
#       clearance of the application team
#     - Transmitted over networks to log aggregators (potentially in cleartext)
#     - Retained for months or years as compliance artifacts
#     - Included in support bundles sent to external vendors
#
#   In R, sensitive data commonly leaks into logs via message(), cat(),
#   print(), warning(), writeLines() to log files, and futile.logger / log4r.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-31: User password logged via message() during authentication
#   VULN-32: Credit card number included in transaction log entry
#   VULN-33: Authentication bearer token printed to stdout
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/532.html
#   https://owasp.org/www-community/vulnerabilities/Information_exposure_through_log_files
# =============================================================================

library(log4r)


# Application log file
LOG_FILE <- "/var/log/rapp/application.log"
logger   <- create.logger(logfile = LOG_FILE, level = "DEBUG")


# -----------------------------------------------------------------------------
# VULN-31: User password logged via message() during authentication
#
# The password parameter is included in a diagnostic log message. If DEBUG
# logging is accidentally left on in production, credentials are written to
# log files and potentially forwarded to centralized logging systems.
# FIX: Never log passwords or credential material at ANY log level.
#      Log only non-sensitive identifiers (user ID, timestamp, success/failure).
# -----------------------------------------------------------------------------
authenticate_user_login <- function(username, password) {
  # VULNERABLE: password written to log
  message(sprintf("[DEBUG] Login attempt — user: %s, password: %s", username, password))

  # Simulate authentication (simplified)
  valid <- (username == "admin" && password == "admin123")

  if (valid) {
    message(sprintf("[INFO] Login successful for user: %s", username))
  } else {
    message(sprintf("[WARN] Login failed for user: %s with password: %s", username, password))
  }
  valid
}


# -----------------------------------------------------------------------------
# VULN-32: Credit card number included in transaction log entry
#
# The full Primary Account Number (PAN) is written to the application log.
# This violates PCI-DSS Requirement 3.3 which prohibits storage of sensitive
# authentication data (full card numbers in logs constitute a PCI violation).
# FIX: Truncate/mask PAN before logging. Only log the last 4 digits:
#      masked_pan <- paste0("****-****-****-", substr(card_number, nchar(card_number)-3, nchar(card_number)))
# -----------------------------------------------------------------------------
log_payment_transaction <- function(transaction_id, card_number, amount, status) {
  # VULNERABLE: full credit card number written to log
  log_entry <- sprintf(
    "[INFO] Transaction %s | Card: %s | Amount: $%.2f | Status: %s",
    transaction_id,
    card_number,   # FULL PAN LOGGED — PCI VIOLATION
    amount,
    status
  )

  # Write to log file
  cat(log_entry, "\n", file = LOG_FILE, append = TRUE)

  # Also write to the log4r logger
  info(logger, log_entry)
}


# -----------------------------------------------------------------------------
# VULN-33: Authentication bearer token printed to stdout
#
# The bearer token (which grants authenticated API access) is printed using
# cat() / print() for debugging. In containerized environments, stdout is
# captured by the container runtime and often forwarded to centralized logging,
# making the token accessible to anyone with log viewer access.
# FIX: Remove debug prints before deploying. Tokens are secrets and must
#      never be logged. If debugging is required, log only the first/last
#      few characters.
# -----------------------------------------------------------------------------
make_authenticated_request <- function(api_endpoint, user_token) {
  # VULNERABLE: bearer token printed to console/stdout
  cat("DEBUG: Making request with token:", user_token, "\n")  # TOKEN IN STDOUT
  print(paste("Authorization header: Bearer", user_token))    # TOKEN IN STDOUT

  response <- httr::GET(
    api_endpoint,
    httr::add_headers(Authorization = paste("Bearer", user_token))
  )

  # VULNERABLE: response headers (which may contain refreshed tokens) also logged
  message("Response headers: ", paste(names(httr::headers(response)), collapse = ", "))
  cat("Full response headers:\n")
  print(httr::headers(response))   # May contain Set-Cookie or new auth tokens

  httr::content(response)
}
