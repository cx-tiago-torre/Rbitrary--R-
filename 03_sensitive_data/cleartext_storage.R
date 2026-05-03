# =============================================================================
# FILE: 03_sensitive_data/cleartext_storage.R
#
# VULNERABILITY CATEGORY: Cleartext Storage of Sensitive Information (CWE-312, CWE-313)
# OWASP TOP 10: A02:2021 - Cryptographic Failures
#
# DESCRIPTION:
#   Storing sensitive data (passwords, PII, financial details, health records)
#   in cleartext — whether in files, databases, or R workspace images —
#   means any party with file system access can read the data without needing
#   to break any encryption.
#
#   R-specific risks include:
#     - write.csv() / write.table() writing credentials to disk in plaintext
#     - save() / save.image() serializing sensitive in-memory variables to
#       .RData files with no encryption
#     - writeLines() to log files containing auth tokens
#     - .Renviron files with secrets committed to version control
#
# VULNERABILITIES IN THIS FILE:
#   VULN-27: Cleartext password written to CSV file
#   VULN-28: Cleartext credentials saved to .RData workspace image
#   VULN-29: Cleartext secrets written to .Renviron file
#   VULN-30: PII (SSN, DOB) written to world-readable file without encryption
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/312.html
#   https://cwe.mitre.org/data/definitions/313.html
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-27: Cleartext password written to CSV file
#
# User account records including plaintext passwords are written to a CSV file.
# Anyone with read access to the file system (or who obtains a backup) can
# read all user passwords directly.
# FIX: Never store plaintext passwords. Hash with bcrypt (sodium::password_store)
#      before storing. Passwords should never appear in exported data files.
# -----------------------------------------------------------------------------
export_user_accounts <- function(users_df, output_path) {
  # VULNERABLE: passwords column written in cleartext to CSV
  # users_df is expected to have columns: id, username, password, email
  write.csv(users_df, file = output_path, row.names = FALSE)
}

# Example call:
# users <- data.frame(
#   id = 1:2,
#   username = c("alice", "bob"),
#   password = c("s3cr3t!", "hunter2"),   # CLEARTEXT PASSWORDS IN FILE
#   email = c("alice@example.com", "bob@example.com")
# )
# export_user_accounts(users, "/var/data/users_export.csv")


# -----------------------------------------------------------------------------
# VULN-28: Cleartext credentials saved to .RData workspace image
#
# save() serializes R objects to a binary .RData file, but this format
# provides NO encryption. It can be trivially loaded with load() by anyone
# who obtains the file. Sensitive variables (db_password, api_key) will be
# fully exposed.
# FIX: Never include credential variables in save(). Use keyring or vault
#      solutions; never persist secrets to disk in R workspace files.
# -----------------------------------------------------------------------------
save_analysis_workspace <- function(analysis_results) {
  # Application credentials in memory (loaded from config at startup)
  db_password <- "Prod_DB_P@ssw0rd_2024"   # CLEARTEXT credential
  api_key     <- "sk_live_abc123xyz789"      # CLEARTEXT API key

  # VULNERABLE: secrets are included in the workspace save
  save(analysis_results, db_password, api_key,
       file = "analysis_workspace.RData")
}


# -----------------------------------------------------------------------------
# VULN-29: Cleartext secrets written to .Renviron file
#
# Writing secrets to .Renviron or .Rprofile means they'll be stored in
# plaintext in the user's home directory, potentially synced to cloud storage
# (iCloud, OneDrive, Dropbox) or exposed in dotfile repositories.
# FIX: Use the keyring package or a secrets manager. If .Renviron is required,
#      ensure it is in .gitignore and .dockerignore.
# -----------------------------------------------------------------------------
setup_environment_config <- function(db_pass, third_party_key) {
  # VULNERABLE: writing cleartext secrets to .Renviron
  renviron_path <- path.expand("~/.Renviron")

  new_entries <- paste0(
    "DB_PASSWORD=", db_pass, "\n",            # CLEARTEXT secret to disk
    "THIRD_PARTY_API_KEY=", third_party_key, "\n"  # CLEARTEXT secret to disk
  )
  # Appends cleartext secrets to the .Renviron file
  cat(new_entries, file = renviron_path, append = TRUE)
}


# -----------------------------------------------------------------------------
# VULN-30: PII (SSN, DOB) written to world-readable file without encryption
#
# Patient or customer records containing sensitive PII are written to a file
# without any encryption. The file permissions are also set to be
# world-readable (Sys.chmod "777"), violating data protection regulations
# (GDPR, HIPAA).
# FIX: Encrypt sensitive files before writing (e.g., using openssl or sodium).
#      Set restrictive file permissions. Anonymize/pseudonymize PII in exports.
# -----------------------------------------------------------------------------
export_patient_records <- function(patients_df, output_path) {
  # VULNERABLE: PII written to unprotected plaintext file
  # patients_df columns: patient_id, name, ssn, dob, diagnosis, insurance_id
  write.csv(patients_df, file = output_path, row.names = FALSE)

  # VULNERABLE: makes the file world-readable
  Sys.chmod(output_path, mode = "0777")
}

# Example:
# patients <- data.frame(
#   patient_id  = 1,
#   name        = "Jane Doe",
#   ssn         = "123-45-6789",     # SSN IN CLEARTEXT
#   dob         = "1980-03-15",
#   diagnosis   = "Hypertension",
#   insurance_id = "INS9876543"
# )
# export_patient_records(patients, "/var/reports/patients_2024.csv")
