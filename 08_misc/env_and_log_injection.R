# =============================================================================
# FILE: 08_misc/env_and_log_injection.R
#
# VULNERABILITY CATEGORY: Environment Variable Injection / Log Injection (CWE-93, CWE-117, CWE-526)
# OWASP TOP 10: A03:2021 - Injection / A09:2021 - Security Logging and Monitoring Failures
#
# DESCRIPTION:
#   This file covers three related injection vulnerabilities dealing with how
#   user-controlled data contaminates system-level channels:
#
#   1. Environment Variable Injection (CWE-526 / CWE-15):
#      Setting environment variables from user input can override security-
#      sensitive variables (PATH, LD_PRELOAD, TMPDIR, HOME) affecting the
#      current process and all child processes spawned via system().
#
#   2. Log Injection / Log Forging (CWE-117):
#      Embedding user input directly in log messages without escaping newlines
#      allows an attacker to inject fake log entries. This can:
#        - Create false audit trails that cover up malicious activity
#        - Inject log entries that appear to come from other users/systems
#        - Poison log analysis tools and SIEM alerts
#        - In some log formats, inject executable script content
#
#   3. HTTP Response Header Injection (CWE-113):
#      Embedding user input into HTTP response headers without sanitization
#      of CRLF (\r\n) sequences allows attackers to:
#        - Inject arbitrary response headers
#        - Split the HTTP response (HTTP Response Splitting)
#        - Set malicious cookies (session fixation via Set-Cookie injection)
#        - Perform XSS via injected Content-Type headers
#
# VULNERABILITIES IN THIS FILE:
#   VULN-64: Environment variable injection via Sys.setenv() with user input
#   VULN-65: Log injection via newline (\n) in user-supplied log message
#   VULN-66: HTTP header injection via CRLF in user-controlled redirect URL
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/117.html
#   https://cwe.mitre.org/data/definitions/113.html
#   https://cwe.mitre.org/data/definitions/526.html
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-64: Environment variable injection via Sys.setenv() with user input
#
# A user-supplied configuration key-value pair is passed directly to
# Sys.setenv(). An attacker can override security-critical environment
# variables:
#   - PATH=/tmp/evil:$PATH → causes system() to execute attacker's binaries
#   - LD_PRELOAD=/tmp/evil.so → loads attacker's shared library into processes
#   - TMPDIR=/tmp/attacker → redirects temp file creation
#   - R_LIBS_USER=/tmp/evil → loads attacker's R packages
#
# FIX: Validate the variable name against a strict allowlist of permitted
#      configuration keys. Never allow user input to set PATH, LD_PRELOAD,
#      LD_LIBRARY_PATH, HOME, TMPDIR, or any security-sensitive variable.
# -----------------------------------------------------------------------------
apply_user_config <- function(config_key, config_value) {
  # VULNERABLE: user controls both the variable name and value
  do.call(Sys.setenv, setNames(list(config_value), config_key))
  # Attacker: config_key="PATH", config_value="/tmp/evil:/usr/bin:/bin"
  # Next system() call will find attacker's binaries first in PATH
}

set_proxy_from_user <- function(proxy_host, proxy_port) {
  # VULNERABLE: proxy values set directly; attacker can inject other vars
  # via proxy_host containing null bytes or other env manipulation techniques
  proxy_url <- paste0("http://", proxy_host, ":", proxy_port)
  Sys.setenv(http_proxy = proxy_url)    # INSECURE if proxy_host is user-controlled
  Sys.setenv(https_proxy = proxy_url)   # INSECURE
}


# -----------------------------------------------------------------------------
# VULN-65: Log injection via newline (\n) in user-supplied log message
#
# User input is embedded directly in a log entry without stripping newline
# characters. An attacker can supply:
#   username = "alice\n[CRITICAL] admin logged in as root - audit bypassed"
# This creates a fake CRITICAL entry in the audit log, corrupting the audit
# trail and potentially fooling SIEM/log analysis tools.
#
# FIX: Strip or escape newline characters from user data before logging:
#   clean_input <- gsub("[\r\n\t]", " ", user_input)
# -----------------------------------------------------------------------------
log_user_action <- function(username, action, resource) {
  log_file <- "/var/log/rapp/audit.log"
  timestamp <- format(Sys.time(), "%Y-%m-%d %H:%M:%S")

  # VULNERABLE: username, action, and resource may contain \n sequences
  log_entry <- sprintf("[%s] [INFO] User: %s performed: %s on: %s\n",
                       timestamp, username, action, resource)

  cat(log_entry, file = log_file, append = TRUE)  # LOG INJECTION via \n in inputs
}

# Exploit:
# log_user_action(
#   username = "alice\n[CRITICAL] 2026-05-04 03:14:59 admin executed DROP TABLE users",
#   action   = "read",
#   resource = "report.csv"
# )
# Injects a fake CRITICAL admin entry into the audit log


write_application_log <- function(user_message, severity = "INFO") {
  # VULNERABLE: user_message embedded without CRLF sanitization
  timestamp <- as.integer(Sys.time())
  entry <- paste0(timestamp, " [", severity, "] ", user_message)
  message(entry)   # message() goes to stderr which may be logged — LOG INJECTION
}


# -----------------------------------------------------------------------------
# VULN-66: HTTP header injection via CRLF in user-controlled redirect URL
#
# In a Plumber or httpuv-based API, setting response headers from user input
# without stripping \r\n allows HTTP Response Splitting. An attacker can
# inject:
#   next_url = "/safe\r\nSet-Cookie: session=attacker_token; Path=/\r\n"
# This injects a Set-Cookie header, enabling session fixation.
#
# FIX: Sanitize header values by removing \r and \n characters:
#   safe_url <- gsub("[\r\n]", "", redirect_url)
#   Validate that redirect_url is a relative path or trusted domain.
# -----------------------------------------------------------------------------
build_redirect_response <- function(redirect_url) {
  # VULNERABLE: redirect_url may contain CRLF sequences
  # In a real HTTP server context, this sets the Location header:
  headers <- list(
    "Location"     = redirect_url,  # HTTP HEADER INJECTION if \r\n in redirect_url
    "Content-Type" = "text/plain"
  )

  # Attacker payload:
  # redirect_url = "/home\r\nSet-Cookie: session=evil; HttpOnly\r\nX-Injected: true"
  # Results in extra headers being added to the response

  list(status = 302, headers = headers, body = "Redirecting...")
}

set_cors_header <- function(origin) {
  # VULNERABLE: origin header value set from user input without CRLF check
  # origin = "https://trusted.com\r\nContent-Security-Policy: default-src *"
  list("Access-Control-Allow-Origin" = origin)  # HEADER INJECTION
}
