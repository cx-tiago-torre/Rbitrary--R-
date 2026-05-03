# =============================================================================
# FILE: 02_broken_auth/hardcoded_credentials.R
#
# VULNERABILITY CATEGORY: Use of Hard-coded Credentials (CWE-798, CWE-259)
# OWASP TOP 10: A07:2021 - Identification and Authentication Failures
#
# DESCRIPTION:
#   Hard-coded credentials embed secrets (passwords, API keys, tokens,
#   connection strings) directly in source code. This is critically dangerous
#   because:
#     - Source code is frequently committed to version control systems (Git)
#       and may be exposed via public repositories, leaked backups, or insider
#       threat scenarios.
#     - Hard-coded secrets cannot be rotated without a code change and redeployment.
#     - Credentials embedded in R scripts are stored in plaintext.
#     - Attackers routinely scan GitHub/GitLab for committed secrets.
#
#   Common R patterns that lead to this issue include direct arguments to
#   dbConnect(), httr::add_headers(), aws.signature, and config files sourced
#   by the script.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-19: Hardcoded database username and password in dbConnect()
#   VULN-20: Hardcoded API key passed in HTTP Authorization header
#   VULN-21: Hardcoded JWT secret used to sign tokens
#   VULN-22: Hardcoded AWS Access Key ID and Secret Access Key
#   VULN-23: Hardcoded SSH private key path and passphrase
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/798.html
#   https://cwe.mitre.org/data/definitions/259.html
#   https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password
# =============================================================================

library(DBI)
library(RMySQL)
library(httr)
library(jose)


# -----------------------------------------------------------------------------
# VULN-19: Hardcoded database username and password in dbConnect()
#
# The production database password is embedded directly in the source file.
# Anyone with read access to this file or the git history can obtain it.
# FIX: Load credentials from environment variables:
#   Sys.getenv("DB_PASSWORD") or the keyring package.
# -----------------------------------------------------------------------------
connect_to_database <- function() {
  # VULNERABLE: hardcoded production credentials
  con <- dbConnect(
    RMySQL::MySQL(),
    host     = "prod-db.internal.example.com",
    port     = 3306,
    dbname   = "production",
    user     = "app_user",
    password = "Sup3rS3cr3tProdP@ssw0rd!"   # HARDCODED PASSWORD
  )
  con
}


# -----------------------------------------------------------------------------
# VULN-20: Hardcoded API key passed in HTTP Authorization header
#
# The third-party service API key is embedded in the source code.
# FIX: Store in environment variable: Sys.getenv("THIRD_PARTY_API_KEY")
#      or use the keyring package for secure credential storage.
# -----------------------------------------------------------------------------
fetch_payment_data <- function(transaction_id) {
  # VULNERABLE: hardcoded API key
  api_key <- "sk_live_4xTp9Qm2Wr8Kn3Lz7Jv6Hs1Yd5Ub0Oc"   # HARDCODED API KEY

  response <- GET(
    paste0("https://api.payments.example.com/transactions/", transaction_id),
    add_headers(Authorization = paste("Bearer", api_key))
  )
  content(response)
}


# -----------------------------------------------------------------------------
# VULN-21: Hardcoded JWT secret used to sign tokens
#
# The JWT signing secret is embedded in source code. An attacker who obtains
# this secret can forge valid JWT tokens and impersonate any user.
# FIX: Generate secret at deployment time and store in environment variable.
# -----------------------------------------------------------------------------
generate_auth_token <- function(user_id, role) {
  # VULNERABLE: hardcoded JWT secret
  jwt_secret <- "my_jwt_signing_secret_key_do_not_share"   # HARDCODED SECRET

  payload <- list(
    sub  = user_id,
    role = role,
    iat  = as.integer(Sys.time()),
    exp  = as.integer(Sys.time()) + 3600L
  )
  jwt_encode_hmac(payload, secret = chartr("", "", jwt_secret))
}


# -----------------------------------------------------------------------------
# VULN-22: Hardcoded AWS Access Key ID and Secret Access Key
#
# AWS credentials embedded in source code are one of the most commonly leaked
# secret types found on public GitHub repositories, often leading to significant
# cloud resource abuse and data breaches.
# FIX: Use IAM instance roles, AWS credential file (~/.aws/credentials),
#      or environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY.
# -----------------------------------------------------------------------------
upload_to_s3 <- function(local_file, s3_bucket, s3_key) {
  # VULNERABLE: hardcoded AWS credentials
  aws_access_key_id     <- "AKIAIOSFODNN7EXAMPLE"                     # HARDCODED
  aws_secret_access_key <- "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" # HARDCODED
  aws_region            <- "us-east-1"

  Sys.setenv(
    AWS_ACCESS_KEY_ID     = aws_access_key_id,
    AWS_SECRET_ACCESS_KEY = aws_secret_access_key,
    AWS_DEFAULT_REGION    = aws_region
  )
  # aws.s3::put_object(file = local_file, object = s3_key, bucket = s3_bucket)
}


# -----------------------------------------------------------------------------
# VULN-23: Hardcoded SSH private key path and passphrase
#
# Both the path to the private key file and its passphrase are hardcoded.
# An attacker can use these to authenticate to SSH-accessible systems.
# FIX: Prompt for passphrase at runtime or use an SSH agent. Never store
#      passphrases in code.
# -----------------------------------------------------------------------------
connect_sftp <- function(remote_host, remote_path) {
  # VULNERABLE: hardcoded key path and passphrase
  private_key_path <- "/home/appuser/.ssh/id_rsa_production"  # HARDCODED PATH
  key_passphrase   <- "correct_horse_battery_staple_123"       # HARDCODED PASSPHRASE

  # ssh::ssh_connect would use these credentials
  session_cmd <- paste0(
    "sftp -i ", private_key_path,
    " appuser@", remote_host, ":", remote_path
  )
  system(session_cmd, intern = TRUE)
}
