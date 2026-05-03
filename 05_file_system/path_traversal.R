# =============================================================================
# FILE: 05_file_system/path_traversal.R
#
# VULNERABILITY CATEGORY: Path Traversal / Directory Traversal (CWE-22, CWE-23)
# OWASP TOP 10: A01:2021 - Broken Access Control
#
# DESCRIPTION:
#   Path traversal (also called directory traversal) occurs when user-controlled
#   input is used to construct a file system path without proper sanitization,
#   allowing an attacker to access files outside the intended directory.
#
#   The classic attack uses "../" sequences to escape the base directory:
#     filename = "../../../../etc/passwd"
#
#   In R, this commonly occurs when:
#     - readLines() / read.csv() / source() are called with paths built from
#       user input using paste0() or file.path()
#     - unzip() / untar() extract archives to paths derived from archive entries
#       (Zip Slip vulnerability)
#     - file.copy() / file.rename() use user-controlled destination paths
#
# VULNERABILITIES IN THIS FILE:
#   VULN-42: Path traversal via user-controlled filename in readLines()
#   VULN-43: Path traversal via paste0() in file download handler
#   VULN-44: Zip Slip via unzip() with unsanitized archive entry names
#   VULN-45: Path traversal in file.copy() destination path
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/22.html
#   https://snyk.io/research/zip-slip-vulnerability
# =============================================================================


# Base directory that should be the "jail" for file access
UPLOAD_DIR   <- "/var/app/uploads/"
REPORTS_DIR  <- "/var/app/reports/"
EXTRACT_DIR  <- "/var/app/extracted/"


# -----------------------------------------------------------------------------
# VULN-42: Path traversal via user-controlled filename in readLines()
#
# The filename parameter is appended to UPLOAD_DIR, but no check verifies
# that the resulting path is still within UPLOAD_DIR.
# An attacker can supply: filename = "../../etc/passwd"
# Resulting path: /var/app/uploads/../../etc/passwd → /etc/passwd
# FIX: Use normalizePath() and verify the result starts with UPLOAD_DIR:
#   safe_path <- normalizePath(file.path(UPLOAD_DIR, filename), mustWork = FALSE)
#   stopifnot(startsWith(safe_path, normalizePath(UPLOAD_DIR)))
# -----------------------------------------------------------------------------
read_uploaded_file <- function(filename) {
  # VULNERABLE: no path sanitization
  file_path <- paste0(UPLOAD_DIR, filename)
  readLines(file_path)
}

# Exploit: read_uploaded_file("../../etc/shadow")
# Exploit: read_uploaded_file("../../../home/appuser/.ssh/id_rsa")


# -----------------------------------------------------------------------------
# VULN-43: Path traversal via paste0() in file download handler
#
# A web-facing download endpoint constructs the file path from a report_name
# URL parameter. An attacker can traverse to configuration files or code.
# FIX: Use basename() to strip directory components, or validate against an
#      allowlist of permitted report names.
# -----------------------------------------------------------------------------
serve_report_file <- function(report_name) {
  # VULNERABLE: report_name may contain ../ sequences
  full_path <- paste0(REPORTS_DIR, report_name, ".csv")

  if (!file.exists(full_path)) {
    stop("Report not found")
  }
  read.csv(full_path)
}

# Exploit: serve_report_file("../../etc/hosts\x00")
# Exploit: serve_report_file("../uploads/malicious_script")


# -----------------------------------------------------------------------------
# VULN-44: Zip Slip via unzip() with unsanitized archive entry names
#
# Zip Slip is a path traversal vulnerability specific to archive extraction.
# A maliciously crafted archive can contain entries with paths like:
#   ../../etc/cron.d/malicious
# When extracted, these files are written outside the intended directory.
# R's unzip() does not validate entry paths by default.
# FIX: List archive entries first, validate each path, then extract:
#   entries <- unzip(zip_path, list = TRUE)$Name
#   for each entry: verify normalizePath(file.path(EXTRACT_DIR, entry)) starts with EXTRACT_DIR
# -----------------------------------------------------------------------------
extract_user_archive <- function(zip_path) {
  # VULNERABLE: unzip() extracts directly to exdir without path validation
  unzip(zip_path, exdir = EXTRACT_DIR)
}

# Exploit: zip archive containing entry "../../etc/cron.d/malicious"
# After extraction: /var/app/extracted/../../etc/cron.d/malicious → /etc/cron.d/malicious


# -----------------------------------------------------------------------------
# VULN-45: Path traversal in file.copy() destination path
#
# The destination path for a file copy operation is constructed from a
# user-supplied sub-directory name. An attacker can escape the intended
# destination and overwrite arbitrary files.
# FIX: Validate dest_subdir with: grepl("^[a-zA-Z0-9_-]+$", dest_subdir)
#      and use normalizePath() to confirm the final path.
# -----------------------------------------------------------------------------
archive_processed_file <- function(source_file, dest_subdir) {
  # VULNERABLE: dest_subdir is user-controlled without validation
  dest_path <- file.path("/var/app/archive", dest_subdir, basename(source_file))

  # normalizePath is not called → traversal sequences remain
  file.copy(source_file, dest_path, overwrite = TRUE)
}

# Exploit: archive_processed_file("/tmp/evil.sh", "../../etc/cron.hourly")
# Result: copies evil.sh to /var/app/archive/../../etc/cron.hourly/evil.sh
#         → /etc/cron.hourly/evil.sh  (executed by cron as root)
