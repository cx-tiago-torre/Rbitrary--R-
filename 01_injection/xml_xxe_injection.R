# =============================================================================
# FILE: 01_injection/xml_xxe_injection.R
#
# VULNERABILITY CATEGORY: XML External Entity (XXE) / XML Injection (CWE-611, CWE-91)
# OWASP TOP 10: A03:2021 - Injection
#
# DESCRIPTION:
#   XML External Entity (XXE) injection occurs when an XML parser processes
#   external entity references within user-supplied XML. This can allow:
#     - Reading arbitrary local files (e.g., /etc/passwd, .Renviron)
#     - Server-Side Request Forgery (fetching internal network resources)
#     - Denial of service via "billion laughs" entity expansion
#
#   XPath Injection occurs when user-controlled input is embedded in an XPath
#   expression used to query an XML document, similar in nature to SQL injection.
#
#   XML Injection occurs when user input is embedded into XML output without
#   escaping, allowing an attacker to modify the XML structure.
#
# VULNERABILITIES IN THIS FILE:
#   VULN-16: XXE via external entity in user-supplied XML (xml2 / xmlTreeParse)
#   VULN-17: XPath Injection via user-controlled XPath expression
#   VULN-18: XML Injection in XML output construction
#
# REFERENCES:
#   https://cwe.mitre.org/data/definitions/611.html
#   https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing
# =============================================================================

library(xml2)
library(XML)


# -----------------------------------------------------------------------------
# VULN-16: XXE via external entity in user-supplied XML
#
# xmlTreeParse() and xml2::read_xml() with certain configurations will process
# DOCTYPE declarations and external entity references. If a user can supply
# the XML content, they can include an entity that reads a local file.
#
# Malicious payload example:
#   <?xml version="1.0"?>
#   <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
#   <user><name>&xxe;</name></user>
#
# FIX: Disable external entity processing. With XML package, set
#      options(XML_NO_EXTERN_ENT = TRUE). Validate/sanitize XML before parsing.
# -----------------------------------------------------------------------------
parse_user_xml <- function(xml_content) {
  # VULNERABLE: parses user-supplied XML with entity expansion enabled (default)
  # The XML package by default resolves external entities
  doc <- xmlTreeParse(xml_content, asText = TRUE, useInternalNodes = TRUE)
  xpathApply(doc, "//name", xmlValue)
}

# Exploit payload:
# xml_content <- '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><user><name>&xxe;</name></user>'
# parse_user_xml(xml_content)


# -----------------------------------------------------------------------------
# VULN-17: XPath Injection via user-controlled XPath expression
#
# The username is embedded directly into an XPath query string. An attacker can
# inject XPath logic to bypass authentication or extract data from the document.
# Example: username = "' or '1'='1"  → matches all users
# Example: username = "admin' or '1'='1"  → bypasses password check
#
# FIX: Use parameterized XPath or escape XPath special characters in user input.
# -----------------------------------------------------------------------------
find_user_in_xml <- function(xml_doc_path, username) {
  doc <- read_xml(xml_doc_path)

  # VULNERABLE: username concatenated directly into XPath expression
  xpath_expr <- paste0("//user[name='", username, "']")
  xml_find_all(doc, xpath_expr)
}

# Exploit: find_user_in_xml("users.xml", "' or '1'='1")
# Result: returns all user nodes regardless of the intended filter


# -----------------------------------------------------------------------------
# VULN-18: XML Injection in XML output construction
#
# User-supplied data is embedded directly into an XML string without escaping
# special characters (<, >, &, ', "). An attacker can inject XML tags or
# entities to corrupt the structure or escalate to XXE.
# Example: user_data = "<role>admin</role>"
#
# FIX: Use xml2::xml_set_attr() / xml_add_child() to build XML programmatically,
#      or escape with: gsub("&", "&amp;", gsub("<", "&lt;", user_data))
# -----------------------------------------------------------------------------
generate_user_xml <- function(username, email) {
  # VULNERABLE: user input is embedded without XML escaping
  xml_string <- paste0(
    "<user>",
    "<name>", username, "</name>",
    "<email>", email, "</email>",
    "</user>"
  )
  xml_string
}

# Exploit: generate_user_xml("<injected/>", "x@x.com</email><role>admin</role><email>")
# Produces malformed/attacker-controlled XML structure
