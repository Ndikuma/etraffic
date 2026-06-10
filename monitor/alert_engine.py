import re
from .models import AlertRule


WEAK_TLS = {"TLS1.0", "TLS1.1"}
SUSPICIOUS_TLDS = {".ru", ".cn", ".tk", ".xyz", ".top", ".pw", ".cc"}


def evaluate_traffic(domain: str, protocol: str, tls_version: str, destination_port: int = None) -> tuple[str, str]:
    """
    Returns (alert_code, alert_detail) for a given traffic entry.
    Checks rules in order: allowlist → blocklist → built-in heuristics.
    """
    rules = AlertRule.objects.filter(is_active=True)

    # Allowlist check — skip alerting for trusted domains
    for rule in rules.filter(rule_type="ALLOW_DOMAIN"):
        if _domain_matches(domain, rule.value):
            return "NONE", ""

    # Explicit domain block
    for rule in rules.filter(rule_type="BLOCK_DOMAIN"):
        if _domain_matches(domain, rule.value):
            return "UNKNOWN_DOMAIN", f"Domain '{domain}' matches block rule: {rule.value}"

    # HTTP detection
    if protocol == "HTTP" or destination_port == 80:
        if rules.filter(rule_type="BLOCK_HTTP").exists() or True:  # always alert HTTP
            return "HTTP_DETECTED", f"Unencrypted HTTP traffic to '{domain}'"

    # Weak TLS
    if tls_version in WEAK_TLS:
        return "WEAK_TLS", f"Deprecated {tls_version} used for '{domain}'"

    # Heuristic: suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if domain.lower().endswith(tld):
            return "UNKNOWN_DOMAIN", f"Suspicious TLD detected: '{domain}'"

    return "NONE", ""


def _domain_matches(domain: str, pattern: str) -> bool:
    """Supports exact match, wildcard (*.example.com), and regex patterns."""
    if pattern.startswith("*."):
        return domain.endswith(pattern[1:]) or domain == pattern[2:]
    if pattern.startswith("re:"):
        return bool(re.search(pattern[3:], domain, re.IGNORECASE))
    return domain.lower() == pattern.lower()
