# =============================================================================
# FILE: 08_misc/redos.R
#
# VULNERABILITY CATEGORY: Regular Expression Denial of Service (CWE-1333, CWE-400)
# OWASP TOP 10: A05:2021 - Security Misconfiguration / A06:2021 - Vulnerable Components
#
# DESCRIPTION:
#   ReDoS (Regular Expression Denial of Service) is a type of Denial of Service
#   attack that exploits the fact that most regex engines use backtracking-based
#   matching. Certain regex patterns exhibit exponential or polynomial worst-case
#   time complexity when processing specially crafted input strings.
#
#   The attack occurs when:
#     1. A regex contains nested quantifiers or alternation with overlap
#        e.g., (a+)+, (a|aa)+, ([a-zA-Z]+)* 
#     2. An attacker provides input that causes maximum backtracking
#     3. The regex engine becomes effectively frozen for seconds/minutes/forever
#
#   In R, all base regex functions (grepl, regmatches, gsub, sub, regexpr,
#   gregexpr, strsplit) use the TRE or PCRE2 engine depending on the perl=
#   argument. PCRE2 with perl=TRUE is especially susceptible to catastrophic
#   backtracking.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-57: ReDoS via catastrophic backtracking in email validation regex
#   VULN-58: User-controlled regex pattern passed to grepl() / regmatches()
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/1333.html
#   https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS
#   https://www.regular-expressions.info/catastrophic.html
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-57: ReDoS via catastrophic backtracking in email validation regex
#
# The regex pattern used for email validation contains nested quantifiers
# (a+)+ which causes exponential backtracking when the input contains many
# repeated characters followed by a character that causes the match to fail.
#
# Proof of catastrophic input:
#   "aaaaaaaaaaaaaaaaaaaaaaaaaaaa@"  (28+ 'a' chars followed by @)
# This causes the regex engine to explore an exponential number of ways to
# partition the 'a' characters between the inner and outer quantifiers.
#
# Benchmark: each additional 'a' roughly doubles the processing time.
#
# FIX: Use a non-backtracking regex engine, rewrite the pattern to avoid
#      nested quantifiers, or use a dedicated email validation library.
# -----------------------------------------------------------------------------
validate_email_address <- function(email) {
  # VULNERABLE: nested quantifier (a+)+ equivalent causes catastrophic backtracking
  # Pattern has the form: ([a-zA-Z0-9._%+-]+)+ which under PCRE exhibits ReDoS
  vulnerable_pattern <- "^([a-zA-Z0-9._%+-]+)+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$"

  # VULNERABLE: using perl=TRUE enables full PCRE which is vulnerable to backtracking
  grepl(vulnerable_pattern, email, perl = TRUE)
}

# ReDoS input: validate_email_address(paste0(strrep("a", 30), "@"))
# This will hang the R process for a very long time.


validate_username_format <- function(username) {
  # VULNERABLE: another catastrophic backtracking pattern
  # (a|aa)+ causes exponential states for inputs like "aaaa...X"
  redos_pattern <- "^(([a-z]|[a-z][a-z])+)$"
  grepl(redos_pattern, username, perl = TRUE)  # VULNERABLE
}

# ReDoS input: validate_username_format(paste0(strrep("a", 25), "!"))


# -----------------------------------------------------------------------------
# VULN-58: User-controlled regex pattern passed to grepl() / regmatches()
#
# Accepting a regex pattern directly from user input allows an attacker to:
#   1. Provide a catastrophically backtracking pattern to cause DoS
#   2. Provide a pattern that matches more than intended (data leakage)
#   3. Exploit regex engine bugs (if any exist in the R version in use)
#
# FIX: Never pass user-supplied strings directly as regex patterns.
#      If search functionality is needed, escape the input with
#      fixed=TRUE (literal match) or use regexpr with a timeout.
# -----------------------------------------------------------------------------
search_log_entries <- function(log_lines, user_pattern) {
  # VULNERABLE: user_pattern is used directly as a regex
  # Attacker can supply: user_pattern = "(a+)+$"  with appropriate input
  matching_lines <- log_lines[grepl(user_pattern, log_lines, perl = TRUE)]  # VULNERABLE
  matching_lines
}

# Exploit:
# evil_pattern <- "(a+)+$"
# evil_input   <- strrep("a", 30)
# search_log_entries(evil_input, evil_pattern)  # Hangs the process

filter_data_by_pattern <- function(data_vector, search_pattern) {
  # VULNERABLE: user-supplied pattern used in regmatches extraction
  matches <- regmatches(data_vector,
                        gregexpr(search_pattern, data_vector, perl = TRUE))  # VULNERABLE
  unlist(matches)
}
