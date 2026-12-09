"""Risk rules: each rule looks at extracted facts and returns a finding or None.
A finding is a dict:
    {"rule": str, "score": int, "detail": str}
"rule" is a short identifier, "score" the risk points it adds,
"detail" a human-readable explanation of why it was reported.
"""
import ipaddress
import re
from pathlib import PurePath

from analyzer.links import get_link_host

AUTH_SCORES = {
    "dmarc": {"fail": 30},
    "spf": {"fail": 15, 'softfail': 5},
    'dkim': {'fail':15}
}

URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
)

DOMAIN_TEXT = re.compile(r"^(https?://)?[a-z0-9.-]+\.[a-z]{2,}(/\S*)?$", re.IGNORECASE)

EXECUTABLE_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif",
    ".js", ".vbs", ".ps1", ".msi", ".jar", ".hta", ".lnk",
)
DECOY_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png", ".zip",
)
MACRO_EXTENSIONS = (
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".doc", ".xls", ".ppt",
)

def _extensions(filename):
    """Lowercased extensions of a file name.

    Example: "Invoice.PDF.exe" -> [".pdf", ".exe"]
    """
    return [s.lower() for s in PurePath(filename).suffixes]

def _related_domains(a, b):
    """
    True if the domains are equal or one is a subdomain of the other.
    """
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def rule_reply_to_mismatch(addresses):
    """Report a Reply-To header pointing to a different domain than From.

    Replies to such a message go to someone else than the visible sender,
    a common trick to collect answers from victims.
    Subdomains count as the same domain (support.bank.invalid ~ bank.invalid).

    Args:
        addresses: dict returned by get_sender_addresses().

    Returns:
        dict: a finding {"rule", "score", "detail"} if the domains differ.
        None if they match, or if From or Reply-To is missing.
    """
    sender = addresses.get("From")
    reply_to = addresses.get("Reply-To")
    if sender is None or reply_to is None:
        return None
    if _related_domains(sender["domain"], reply_to["domain"]):
        return None
    return {
        "rule": "reply_to_mismatch",
        "score": 20,
        "detail": (
            f"Reply-To domain {reply_to['domain']} differs from "
            f"From domain {sender['domain']}"
        ),
    }

def rule_return_path_mismatch(addresses):
    """
    Report a Return-Path in a different domain than from.
    SPF checks the Return-Path domain, not From, so a sender can pass SPF with its own domain
    while showing someone else's in from.

    Args:
        addresses: dict returned by get_sender_addresses()
    
    Returns:
        dict: a finding {"rule", "score", "detail"} if the domains differ.
        None if they match or if From or Return-Path is missing.
    """
    sender = addresses.get("From")
    return_path = addresses.get("Return-Path")
    if sender is None or return_path is None:
        return None
    if _related_domains(sender["domain"], return_path["domain"]):
        return None
    return {
        "rule": "return_path_mismatch",
        "score": 10,
        "detail": (
            f"Return-Path domain {return_path['domain']} differs from "
            f"From domain {sender['domain']}"
        )
    }

def rule_auth_failed(auth):
    """
    Report failed SPF, DKIM, DMARC cheks.
    Severity depends on the method and the result.

    Args:
        auth: dict returned by get_auth_results().

    Returns:
        dict: a finding {"rule", "score", "detail"} with the points of all
        failed checks added up, e.g. detail "dmarc=fail, spf=softfail".
        None if no check failed.
    """
    score = 0
    failed = []
    for method, scores in AUTH_SCORES.items():
        result = auth.get(method)
        if result in scores:
            score += scores[result]
            failed.append(f"{method}={result}")
    if not failed:
        return None
    return {
        "rule": "auth_failed",
        "score": score,
        "detail": "Failed authentication cheks: " + ", ".join(failed),
    }

def _is_ip(host):
    """True if host is an IP address (v4 or v6), not a domain name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def rule_ip_link(links):
    """Report links that point to a raw IP address instead of a domain.

    Args:
        links: list of URLs returned by get_links().

    Returns:
        dict: a finding if at least one link uses an IP address.
        None otherwise.
    """
    ip_links = []
    for url in links:
        host = get_link_host(url)
        if host and _is_ip(host):
            ip_links.append(url)
    if not ip_links:
        return None
    return {
        "rule": "ip_link",
        "score": 25,
        "detail": "Links pointing to an IP address: " + ", ".join(ip_links),
    }

def _is_shortener(host):
    """True if host is a known URL shortener or its subdomain (www.bit.ly)."""
    return any(host==s or host.endswith("."+s) for s in URL_SHORTENERS)

def rule_shortened_link(links):
    """Report links that go through a URL shortener.

    A shortener hides the real destination of a link, so the user cannot see where it leads before clicking.

    Args:
        links: list of URLs returned by get_links().
    
    Returns:
        dict: a finding if at least one link uses a shortener.
        None otherwise.
    """
    short_links = []
    for url in links:
        host = get_link_host(url)
        if host and _is_shortener(host):
            short_links.append(url)
    if not short_links:
        return None
    return {
        "rule": "shortened_link",
        "score": 15,
        "detail": "Links hidden behind a URL shortener: " + ", ".join(short_links)
    }

def _host_from_text(text):
    """Return the host shown in a link's visible text, or None.
    
    None means the text does not look like an address (e.g. "Click here").
    """
    if not DOMAIN_TEXT.match(text):
        return None
    if not text.lower().startswith(("http://", "https://")):
        text = "http://"+text
    return get_link_host(text)

def rule_link_text_mismatch(html_links):
    """Report links whose visible text shows a different domain than the real URL.

     Example: <a href="https://evil.invalid">https://bank.invalid</a>
    The user sees bank.invalid but is taken to evil.invalid.

    Args:
        html_links: list of {"text", "url"} dicts returned by get_html_links().

    Returns:
        dict: a finding if at least one link text points elsewhere than its URL.
        None otherwise.
    """
    mismatches=[]
    for link in html_links:
        shown = _host_from_text(link['text'])
        real = get_link_host(link["url"])
        if shown is None or real is None:
            continue
        if not _related_domains(shown, real):
            mismatches.append(f"{shown} -> {real}")
    if not mismatches:
        return None
    return {
        "rule": "link_text_mismatch",
        "score": 30,
        "detail": "Link text shows a different domain tha the real URL: "
        + ", ".join(mismatches),
    }

def rule_executable_attachment(attachments):
    """Report attachments that can run code when opened (.exe, .js, ...).

    Args:
        attachments: list of dicts returned by get_attachments().

    Returns:
        dict: a finding if at least one attachment is executable.
        None otherwise.
    """
    found = []
    for att in attachments:
        name = att.get("filename")
        if not name:
            continue
        exts = _extensions(name)
        if exts and exts[-1] in EXECUTABLE_EXTENSIONS:
            found.append(name)
    if not found:
        return None
    return {
        "rule": "executable_attachment",
        "score": 40,
        "detail": "Executable attachments: " + ", ".join(found),
    }


def rule_double_extension(attachments):
    """Report attachments that hide an executable behind a document extension.

    Example: invoice.pdf.exe - Windows often hides ".exe",
    so the user only sees "invoice.pdf".

    Args:
        attachments: list of dicts returned by get_attachments().

    Returns:
        dict: a finding if at least one attachment has a double extension.
        None otherwise.
    """
    found = []
    for att in attachments:
        name = att.get("filename")
        if not name:
            continue
        exts = _extensions(name)
        if (
            len(exts) >= 2
            and exts[-1] in EXECUTABLE_EXTENSIONS
            and exts[-2] in DECOY_EXTENSIONS
        ):
            found.append(name)
    if not found:
        return None
    return {
        "rule": "double_extension",
        "score": 30,
        "detail": "Attachments with a double extension: " + ", ".join(found),
    }


def rule_macro_attachment(attachments):
    """Report Office documents that may contain macros (.docm, .xls, ...).

    Args:
        attachments: list of dicts returned by get_attachments().

    Returns:
        dict: a finding if at least one attachment may contain macros.
        None otherwise.
    """
    found = []
    for att in attachments:
        name = att.get("filename")
        if not name:
            continue
        exts = _extensions(name)
        if exts and exts[-1] in MACRO_EXTENSIONS:
            found.append(name)
    if not found:
        return None
    return {
        "rule": "macro_attachment",
        "score": 20,
        "detail": "Attachments that may contain macros: " + ", ".join(found),
    }