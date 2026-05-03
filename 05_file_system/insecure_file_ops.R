# =============================================================================
# FILE: 05_file_system/insecure_file_ops.R
#
# VULNERABILITY CATEGORY: Insecure Temporary File / Race Condition / Insecure Permissions
#                          (CWE-377, CWE-367, CWE-732)
# OWASP TOP 10: A01:2021 - Broken Access Control
#
# DESCRIPTION:
#   Several file system operation patterns in R can introduce security
#   vulnerabilities even without obvious injection:
#
#   1. Predictable Temporary Files (CWE-377): Creating temp files with
#      predictable names allows symlink attacks where an attacker pre-creates
#      a symlink at the predictable path pointing to a sensitive target file,
#      causing the application to overwrite it.
#
#   2. TOCTOU Race Condition (CWE-367): "Time-Of-Check to Time-Of-Use" races
#      occur when the existence/permission check and the subsequent use of a
#      file are not atomic. Between the check and use, an attacker can swap
#      the file or create a symlink.
#
#   3. Insecure File Permissions (CWE-732): Creating files or directories with
#      overly permissive modes (e.g., 0777) allows other local users or
#      processes to read, modify, or execute them.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-46: Predictable temporary filename constructed from PID/timestamp
#   VULN-47: World-readable file created with sensitive data (mode 0666/0777)
#   VULN-48: TOCTOU race condition between file.exists() check and file use
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/377.html
#   https://cwe.mitre.org/data/definitions/367.html
#   https://cwe.mitre.org/data/definitions/732.html
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-46: Predictable temporary filename constructed from PID/timestamp
#
# Constructing temp file names from predictable values (process ID, timestamp)
# allows an attacker to pre-create a symlink at that path pointing to a file
# they want to overwrite (e.g., /etc/passwd, a cron job file, or an authorized_keys file).
# When the application writes to the temp file, it follows the symlink.
# FIX: Use tempfile() which generates a random name from the OS, or better:
#   tmp <- tempfile(fileext = ".csv")
#   The OS temp dir + random suffix provides safe temporary file creation.
# -----------------------------------------------------------------------------
create_temp_export_file <- function(data_frame) {
  # VULNERABLE: temp filename is predictable (PID + timestamp)
  pid       <- Sys.getpid()
  timestamp <- format(Sys.time(), "%Y%m%d%H%M%S")
  tmp_path  <- paste0("/tmp/export_", pid, "_", timestamp, ".csv")   # PREDICTABLE

  write.csv(data_frame, tmp_path, row.names = FALSE)
  tmp_path
}

# Attacker pre-creates: ln -s /home/victim/.ssh/authorized_keys /tmp/export_1234_20240501120000.csv
# Then the write.csv() overwrites the authorized_keys file.


# -----------------------------------------------------------------------------
# VULN-47: World-readable file created with sensitive data (mode 0666)
#
# Setting file permissions to 0666 (rw-rw-rw-) or 0777 (rwxrwxrwx) allows
# ALL local users on the system to read (and in the 0777 case, execute) the
# file. When the file contains sensitive data such as credentials, private
# keys, or PII, this grants unauthorized access.
# FIX: Use restrictive permissions (0600 = rw-------) for sensitive files.
#      Set file creation umask appropriately before writing.
# -----------------------------------------------------------------------------
write_credentials_to_cache <- function(username, token) {
  cache_file <- file.path(Sys.getenv("HOME"), ".app_credentials")

  # Write credentials to file
  cred_content <- paste0("username=", username, "\ntoken=", token, "\n")
  writeLines(cred_content, con = cache_file)

  # VULNERABLE: sets world-readable permissions on a credentials file
  Sys.chmod(cache_file, mode = "0666")   # Any local user can read the token
}

write_config_with_secrets <- function(db_pass, api_key, config_path) {
  config_lines <- c(
    paste0("db_password=", db_pass),
    paste0("api_key=", api_key)
  )
  writeLines(config_lines, con = config_path)

  # VULNERABLE: world-executable + world-readable config file
  Sys.chmod(config_path, mode = "0777")   # INSECURE
}


# -----------------------------------------------------------------------------
# VULN-48: TOCTOU race condition between file.exists() check and file use
#
# The function checks if the output file already exists and only writes if it
# doesn't. However, between the file.exists() check and the writeLines() call,
# an attacker can create a symlink at output_path pointing to a sensitive file.
# The application then overwrites the symlink target.
#
# This is the classic TOCTOU (Time-Of-Check Time-Of-Use) pattern.
# FIX: Use atomic operations. On POSIX systems, open the file with O_CREAT|O_EXCL
#      flags (no equivalent in base R — use the sys package or C extension).
#      Alternatively, use a random temp file and then rename() atomically.
# -----------------------------------------------------------------------------
safe_write_report <- function(report_data, output_path) {
  # VULNERABLE: TOCTOU — check and use are not atomic
  if (!file.exists(output_path)) {           # CHECK  ← attacker creates symlink HERE
    writeLines(report_data, con = output_path)  # USE   ← follows symlink, overwrites target
  } else {
    message("File already exists, skipping write.")
  }
}

# Attacker script (runs concurrently):
# while true; do
#   ln -sf /etc/cron.d/attacker_job /var/app/reports/weekly_report.txt
# done
