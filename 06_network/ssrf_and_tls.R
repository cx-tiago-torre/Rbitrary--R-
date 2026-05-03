# =============================================================================
# FILE: 06_network/ssrf_and_tls.R
#
# VULNERABILITY CATEGORY: SSRF / TLS Bypass / Insecure Network Communication
#                          (CWE-918, CWE-295, CWE-319, CWE-601)
# OWASP TOP 10: A10:2021 - Server-Side Request Forgery (SSRF)
#               A02:2021 - Cryptographic Failures
#               A01:2021 - Broken Access Control (Open Redirect)
#
# DESCRIPTION:
#   Network-related vulnerabilities in R applications:
#
#   SSRF (CWE-918): The application fetches a remote resource based on a
#   URL supplied by the user. An attacker can direct the server to make
#   requests to internal services (169.254.169.254 cloud metadata, internal
#   APIs, databases accessible only from the server network).
#
#   TLS Certificate Bypass (CWE-295): Disabling SSL/TLS certificate
#   verification allows Man-in-the-Middle (MITM) attacks. The connection
#   is encrypted but the identity of the server is not verified.
#
#   Cleartext Transmission (CWE-319): Sending sensitive data over HTTP
#   instead of HTTPS means it can be intercepted in transit.
#
#   Open Redirect (CWE-601): Redirecting users to an attacker-controlled
#   URL, enabling phishing attacks.
#
#   Credentials in URL (CWE-255): Embedding credentials in URLs causes them
#   to appear in server access logs, browser history, and Referer headers.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-49: SSRF via user-controlled URL in GET request
#   VULN-50: TLS certificate verification disabled (ssl_verifypeer = FALSE)
#   VULN-51: Sensitive data sent over HTTP (cleartext)
#   VULN-52: Open redirect to user-controlled URL
#   VULN-53: Credentials embedded in URL
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/918.html
#   https://cwe.mitre.org/data/definitions/295.html
#   https://owasp.org/www-community/attacks/Server_Side_Request_Forgery
# =============================================================================

library(httr)
library(curl)


# -----------------------------------------------------------------------------
# VULN-49: SSRF via user-controlled URL in GET request
#
# The webhook_url parameter is fetched without any validation. An attacker
# can supply URLs pointing to:
#   - http://169.254.169.254/latest/meta-data/ (AWS EC2 instance metadata)
#   - http://10.0.0.1/admin (internal admin interfaces)
#   - file:///etc/passwd (local file inclusion via file:// scheme)
#   - http://internal-db:5432 (internal database probing)
# FIX: Validate the URL against an allowlist of permitted hosts. Reject
#      private IP ranges (RFC 1918), localhost, and non-http(s) schemes.
# -----------------------------------------------------------------------------
send_webhook_notification <- function(webhook_url, payload) {
  # VULNERABLE: user-controlled URL fetched without validation
  response <- POST(
    webhook_url,   # SSRF: no URL validation
    body    = payload,
    encode  = "json"
  )
  content(response)
}

# Exploit: send_webhook_notification("http://169.254.169.254/latest/meta-data/iam/security-credentials/", list())
# Exploit: send_webhook_notification("http://internal-redis:6379/", list())


# -----------------------------------------------------------------------------
# VULN-50: TLS certificate verification disabled (ssl_verifypeer = FALSE)
#
# Setting ssl_verifypeer = FALSE or ssl_verifyhost = FALSE instructs the HTTP
# client to accept ANY certificate, including self-signed or certificates from
# an attacker performing a MITM attack. The connection is encrypted but the
# server identity is NOT verified.
# This is sometimes added to "fix" SSL errors in development but left in
# production code.
# FIX: Never disable certificate verification. Fix the root cause (install
#      the correct CA certificate bundle, set httr::set_config(config(cainfo = ...)))
# -----------------------------------------------------------------------------
fetch_internal_api <- function(api_url, auth_token) {
  # VULNERABLE: TLS verification completely disabled
  response <- GET(
    api_url,
    config = config(
      ssl_verifypeer = 0,   # INSECURE: disables peer cert verification
      ssl_verifyhost = 0    # INSECURE: disables hostname verification
    ),
    add_headers(Authorization = paste("Bearer", auth_token))
  )
  content(response)
}

fetch_with_curl_no_verify <- function(url) {
  # VULNERABLE: equivalent using curl directly
  h <- new_handle()
  handle_setopt(h, ssl_verifypeer = FALSE, ssl_verifyhost = FALSE)   # INSECURE
  curl_fetch_memory(url, handle = h)
}


# -----------------------------------------------------------------------------
# VULN-51: Sensitive data sent over HTTP (cleartext transmission)
#
# Authentication credentials and PII are transmitted over plain HTTP instead
# of HTTPS. Any network observer (ISP, Wi-Fi eavesdropper, MITM) can read
# the credentials in transit.
# FIX: Always use HTTPS endpoints. Enforce HSTS. Reject http:// URLs at the
#      API layer.
# -----------------------------------------------------------------------------
login_to_legacy_api <- function(username, password) {
  # VULNERABLE: credentials sent over plaintext HTTP
  response <- POST(
    "http://legacy-api.internal.example.com/login",   # HTTP, not HTTPS
    body = list(
      username = username,
      password = password   # PASSWORD IN CLEARTEXT OVER THE WIRE
    ),
    encode = "form"
  )
  content(response)
}

submit_patient_data <- function(patient_record) {
  # VULNERABLE: PII/medical data sent over HTTP
  POST(
    "http://ehr-system.hospital.internal/api/patients",  # HTTP
    body   = patient_record,
    encode = "json"
  )
}


# -----------------------------------------------------------------------------
# VULN-52: Open redirect to user-controlled URL
#
# The application redirects users to a URL derived from user input without
# validating that the target is a trusted domain. Attackers use this to
# create convincing phishing links that start with a trusted domain:
#   https://trusted-app.example.com/redirect?next=https://evil.com/fake-login
# FIX: Validate the redirect target against an allowlist of trusted domains.
#      Use relative paths instead of absolute URLs for internal redirects.
# -----------------------------------------------------------------------------
handle_post_login_redirect <- function(next_url, user_session) {
  # VULNERABLE: no validation that next_url is a trusted domain
  if (!is.null(user_session$authenticated) && user_session$authenticated) {
    # In a Plumber/Shiny context this would set the Location header
    # Represented here as the pattern SAST should flag:
    redirect_target <- next_url   # OPEN REDIRECT: attacker controls destination
    list(status = 302, location = redirect_target)
  }
}

# Exploit: next_url = "https://evil-phishing.com/fake-login"


# -----------------------------------------------------------------------------
# VULN-53: Credentials embedded in URL
#
# Embedding credentials (username:password) directly in a URL causes them to
# appear in:
#   - Web server access logs (Referer header of subsequent requests)
#   - Browser history and bookmark files
#   - Network monitoring tools
#   - Reverse proxy / load balancer logs
# FIX: Pass credentials via the Authorization header or a POST body instead.
# -----------------------------------------------------------------------------
connect_to_ftp <- function(host, username, password) {
  # VULNERABLE: credentials embedded in the URL
  ftp_url <- paste0("ftp://", username, ":", password, "@", host, "/data/")
  # Logs will contain: ftp://admin:P@ssw0rd@ftp.example.com/data/
  result <- GET(ftp_url)   # CREDENTIALS IN URL
  content(result)
}

query_database_via_url <- function(db_host, db_user, db_pass, db_name) {
  # VULNERABLE: database credentials in connection URL
  conn_string <- paste0("postgresql://", db_user, ":", db_pass,
                        "@", db_host, "/", db_name)  # CREDENTIALS IN URL
  conn_string  # This URL may be logged by any middleware
}
