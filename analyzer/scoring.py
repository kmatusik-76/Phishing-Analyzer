"""Run all risk rules on a message and turn their findings into a risk level."""
from analyzer import rules
from analyzer.attachments import get_attachments
from analyzer.headers import get_auth_results, get_sender_addresses
from analyzer.links import get_html_links, get_links

# (minimum score, level), checked from the highest threshold down
RISK_LEVELS = (
    (60, "high"),
    (30, "medium"),
    (0, "low"),
)


def get_risk_level(score):
    """Turn a total score into a risk level: "low", "medium" or "high".

    Example: get_risk_level(45) -> "medium"
    """
    for threshold, level in RISK_LEVELS:
        if score >= threshold:
            return level
    return "low"


def run_rules(msg):
    """Extract facts from the message, run every rule and collect findings.

    Returns:
        list: findings of the rules that reported something (no None values).
    """
    addresses = get_sender_addresses(msg)
    auth = get_auth_results(msg)
    links = get_links(msg)
    html_links = get_html_links(msg)
    attachments = get_attachments(msg)

    results = [
        rules.rule_reply_to_mismatch(addresses),
        rules.rule_return_path_mismatch(addresses),
        rules.rule_auth_failed(auth),
        rules.rule_ip_link(links),
        rules.rule_shortened_link(links),
        rules.rule_link_text_mismatch(html_links),
        rules.rule_executable_attachment(attachments),
        rules.rule_double_extension(attachments),
        rules.rule_macro_attachment(attachments),
    ]
    return [finding for finding in results if finding is not None]


def analyze(msg):
    """Analyze a message and return its total score, risk level and findings.

    Returns:
        dict: {"score": int, "level": str, "findings": list}
    """
    findings = run_rules(msg)
    score = sum(finding["score"] for finding in findings)
    return {
        "score": score,
        "level": get_risk_level(score),
        "findings": findings,
    }