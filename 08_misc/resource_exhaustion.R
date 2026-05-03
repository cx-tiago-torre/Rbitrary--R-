# =============================================================================
# FILE: 08_misc/resource_exhaustion.R
#
# VULNERABILITY CATEGORY: Uncontrolled Resource Consumption (CWE-400, CWE-789)
# OWASP TOP 10: A05:2021 - Security Misconfiguration
#
# DESCRIPTION:
#   Resource exhaustion vulnerabilities allow an attacker to consume excessive
#   CPU, memory, or disk resources by supplying large or maliciously crafted
#   inputs, causing Denial of Service (DoS) for legitimate users.
#
#   R is particularly susceptible to resource exhaustion because:
#     - R is single-threaded by default; a blocked R process serves no requests
#     - R eagerly allocates memory for vectors (vector(length = 1e12) will OOM)
#     - R does not enforce memory or time limits by default
#     - Numeric inputs from users are often used as-is for allocation sizes
#       (e.g., n_rows, buffer_size, iterations)
#
#   In a Shiny application or Plumber API, resource exhaustion affects all
#   concurrent users sharing the same R process.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-59: Memory exhaustion via user-controlled large vector allocation
#   VULN-60: CPU exhaustion via user-controlled nested loop iteration count
#   VULN-61: Disk exhaustion via unbounded file write in a loop
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/400.html
#   https://cwe.mitre.org/data/definitions/789.html
# =============================================================================


# -----------------------------------------------------------------------------
# VULN-59: Memory exhaustion via user-controlled allocation size
#
# The n_samples parameter from user input is used directly to allocate a
# vector. An attacker can supply n_samples = 1e12 to attempt to allocate
# 8 TB of memory (1e12 doubles × 8 bytes), crashing the R process or the
# entire server via OOM kill.
# FIX: Enforce a maximum bound on user-supplied allocation sizes:
#   n_samples <- min(as.integer(n_samples), MAX_ALLOWED_SAMPLES)
#   where MAX_ALLOWED_SAMPLES is a reasonable limit (e.g., 1e6).
# -----------------------------------------------------------------------------
generate_simulation_data <- function(n_samples, mean_val, sd_val) {
  # VULNERABLE: n_samples is user-controlled with no upper bound
  # An attacker can supply n_samples = .Machine$integer.max or 1e12
  simulated_data <- rnorm(n = n_samples, mean = mean_val, sd = sd_val)  # MEMORY EXHAUSTION
  simulated_data
}

allocate_result_matrix <- function(n_rows, n_cols) {
  # VULNERABLE: both dimensions are user-controlled
  # n_rows = 1e6, n_cols = 1e6 → attempts to allocate 8 TB
  result_matrix <- matrix(0, nrow = n_rows, ncol = n_cols)  # MEMORY EXHAUSTION
  result_matrix
}


# -----------------------------------------------------------------------------
# VULN-60: CPU exhaustion via user-controlled nested loop count
#
# The iterations parameter from user input drives nested computation without
# any cap. An attacker supplying iterations = 1e8 causes the server to spend
# hours on a single computation, blocking all other requests.
# FIX: Cap iterations and use setTimeLimit() or R.utils::withTimeout() to
#      impose a maximum execution time budget per request.
# -----------------------------------------------------------------------------
run_user_simulation <- function(iterations, complexity_factor) {
  # VULNERABLE: no upper bound on iterations or complexity_factor
  results <- numeric(iterations)

  for (i in seq_len(iterations)) {                    # CPU EXHAUSTION
    for (j in seq_len(complexity_factor)) {           # NESTED: O(n*m) complexity
      results[i] <- results[i] + sin(i * j * pi)
    }
  }
  sum(results)
}

# Exploit: run_user_simulation(1e8, 1e4)  — effectively infinite loop


compute_primes_up_to <- function(limit) {
  # VULNERABLE: limit is user-controlled, no cap
  # Sieve of Eratosthenes with user-supplied limit
  # limit = 1e10 would require ~1.25 GB just for the boolean vector
  is_prime <- rep(TRUE, limit)   # MEMORY + CPU EXHAUSTION if limit is large
  is_prime[1] <- FALSE
  for (i in 2:floor(sqrt(limit))) {
    if (is_prime[i]) {
      is_prime[seq(i * i, limit, by = i)] <- FALSE
    }
  }
  which(is_prime)
}


# -----------------------------------------------------------------------------
# VULN-61: Disk exhaustion via unbounded file write in a loop
#
# Log entries are written to disk in a loop driven by user-supplied count.
# An attacker can specify count = 1e9 to fill the disk partition, causing
# the application and potentially the OS to fail once disk is full.
# FIX: Enforce a maximum number of entries per request and rotate/size-cap
#      log files. Use a proper logging framework with log rotation configured.
# -----------------------------------------------------------------------------
generate_audit_log <- function(user_id, action, count, log_path) {
  # VULNERABLE: count is user-controlled with no upper bound
  con <- file(log_path, open = "a")
  on.exit(close(con))

  timestamp <- Sys.time()
  for (i in seq_len(count)) {   # DISK EXHAUSTION if count is very large
    log_entry <- sprintf("[%s] user=%s action=%s sequence=%d\n",
                         format(timestamp), user_id, action, i)
    cat(log_entry, file = con)
  }
}

# Exploit: generate_audit_log("attacker", "test", 1e9, "/var/log/audit.log")
# Fills /var/log partition → system-wide Denial of Service
