# =============================================================================
# FILE: 01_injection/sql_injection.R
#
# VULNERABILITY CATEGORY: SQL Injection (CWE-89)
# OWASP TOP 10: A03:2021 - Injection
#
# DESCRIPTION:
#   SQL Injection occurs when untrusted user-supplied data is incorporated
#   directly into a SQL query without proper sanitization or parameterization.
#   In R, this commonly occurs when developers build query strings using paste(),
#   paste0(), or sprintf() with user-controlled variables, then pass the result
#   to DBI::dbGetQuery(), dbExecute(), or similar database functions.
#
#   An attacker can manipulate the query to:
#     - Bypass authentication
#     - Extract or modify arbitrary data
#     - Execute administrative database operations
#     - In some configurations, execute OS commands
#
# VULNERABILITIES IN THIS FILE:
#   VULN-01: SQL Injection via paste0() string concatenation (login query)
#   VULN-02: SQL Injection in LIKE clause via sprintf()
#   VULN-03: SQL Injection via unsanitized ORDER BY column name
#   VULN-04: Second-order SQL Injection (stored then executed)
#   VULN-05: SQL Injection in IN clause via collapsed vector
#   VULN-06: Blind SQL Injection via boolean-based condition
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/89.html
#   https://owasp.org/www-community/attacks/SQL_Injection
# =============================================================================

library(DBI)
library(RSQLite)

# Helper: open an in-memory SQLite database for demonstration
open_db <- function() {
  con <- dbConnect(RSQLite::SQLite(), ":memory:")
  dbExecute(con, "CREATE TABLE users (id INTEGER, username TEXT, password TEXT, role TEXT)")
  dbExecute(con, "INSERT INTO users VALUES (1, 'admin', 'secret', 'admin')")
  dbExecute(con, "INSERT INTO users VALUES (2, 'alice', 'pass123', 'user')")
  dbExecute(con, "CREATE TABLE products (id INTEGER, name TEXT, price REAL, category TEXT)")
  dbExecute(con, "INSERT INTO products VALUES (1, 'Widget', 9.99, 'hardware')")
  dbExecute(con, "INSERT INTO products VALUES (2, 'Gadget', 19.99, 'electronics')")
  con
}

# -----------------------------------------------------------------------------
# VULN-01: SQL Injection via paste0() string concatenation
#
# The username and password parameters are concatenated directly into the SQL
# query. An attacker can supply: username = "' OR '1'='1" to bypass auth.
# FIX: Use parameterized queries with dbGetQuery(con, query, params = list(...))
# -----------------------------------------------------------------------------
login_user <- function(username, password) {
  con <- open_db()
  on.exit(dbDisconnect(con))

  # VULNERABLE: direct string concatenation
  query <- paste0("SELECT * FROM users WHERE username = '", username,
                  "' AND password = '", password, "'")
  result <- dbGetQuery(con, query)
  nrow(result) > 0
}

# Exploit example: login_user("' OR '1'='1", "anything")


# -----------------------------------------------------------------------------
# VULN-02: SQL Injection in LIKE clause via sprintf()
#
# The search_term is embedded inside a LIKE pattern using sprintf(). An attacker
# can inject: search_term = "' UNION SELECT id,username,password,role FROM users--"
# FIX: Use parameterized query: dbGetQuery(con, "SELECT * FROM products WHERE name LIKE ?", list(paste0("%", search_term, "%")))
# -----------------------------------------------------------------------------
search_products <- function(search_term) {
  con <- open_db()
  on.exit(dbDisconnect(con))

  # VULNERABLE: sprintf embeds user input directly
  query <- sprintf("SELECT * FROM products WHERE name LIKE '%%%s%%'", search_term)
  dbGetQuery(con, query)
}

# Exploit example: search_products("' UNION SELECT id,username,password,role FROM users--")


# -----------------------------------------------------------------------------
# VULN-03: SQL Injection via unsanitized ORDER BY column name
#
# ORDER BY cannot be parameterized in standard SQL, but the column name must
# still be validated against an allowlist. An attacker supplying:
#   sort_col = "1; DROP TABLE products--"
# can cause destructive queries.
# FIX: Validate sort_col against an explicit allowlist of column names.
# -----------------------------------------------------------------------------
get_products_sorted <- function(sort_col) {
  con <- open_db()
  on.exit(dbDisconnect(con))

  # VULNERABLE: no validation of sort_col
  query <- paste0("SELECT * FROM products ORDER BY ", sort_col)
  dbGetQuery(con, query)
}

# Exploit example: get_products_sorted("price; DROP TABLE products--")


# -----------------------------------------------------------------------------
# VULN-04: Second-order SQL Injection (stored then executed)
#
# The username is stored safely on registration but later retrieved and embedded
# raw into another query without escaping. If an attacker registers with
# username = "admin'--", the second query can be manipulated.
# FIX: Always use parameterized queries even when data was previously stored.
# -----------------------------------------------------------------------------
register_user <- function(con, username, password) {
  # Inserted with a parameterized query — appears safe at first glance
  dbExecute(con, "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            params = list(username, password, "user"))
}

change_password_for_user <- function(con, logged_in_username, new_password) {
  # The username was retrieved from DB (trusted?), but re-embedded unsafely
  stored_username <- dbGetQuery(con,
    "SELECT username FROM users WHERE username = ?",
    params = list(logged_in_username))$username[1]

  # VULNERABLE: stored_username injected directly into a new query
  query <- paste0("UPDATE users SET password = '", new_password,
                  "' WHERE username = '", stored_username, "'")
  dbExecute(con, query)
}


# -----------------------------------------------------------------------------
# VULN-05: SQL Injection in IN clause via collapsed vector
#
# User-supplied IDs are pasted into an IN clause. An attacker can supply:
#   ids = c("1", "1) OR 1=1--")
# FIX: Validate that each ID is an integer; use parameterized IN with glue or
#      generate placeholders: paste(rep("?", length(ids)), collapse=",")
# -----------------------------------------------------------------------------
get_users_by_ids <- function(ids) {
  con <- open_db()
  on.exit(dbDisconnect(con))

  # VULNERABLE: ids collapsed directly into SQL
  id_list <- paste(ids, collapse = ", ")
  query <- paste0("SELECT * FROM users WHERE id IN (", id_list, ")")
  dbGetQuery(con, query)
}

# Exploit example: get_users_by_ids(c("1", "1) UNION SELECT id,username,password,role FROM users--"))


# -----------------------------------------------------------------------------
# VULN-06: Blind SQL Injection via boolean-based condition
#
# The username existence check returns TRUE/FALSE but still embeds the input.
# An attacker can infer data character-by-character using:
#   username = "admin' AND SUBSTR(password,1,1)='s'--"
# FIX: Use parameterized query.
# -----------------------------------------------------------------------------
user_exists <- function(username) {
  con <- open_db()
  on.exit(dbDisconnect(con))

  # VULNERABLE: username embedded without parameterization
  query <- paste0("SELECT COUNT(*) as cnt FROM users WHERE username = '", username, "'")
  result <- dbGetQuery(con, query)
  result$cnt[1] > 0
}

# Exploit: user_exists("admin' AND SUBSTR(password,1,1)='s'--")
