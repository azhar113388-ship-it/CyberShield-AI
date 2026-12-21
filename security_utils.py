"""Defensive, offline security heuristics (no network requests are ever made).

Nothing here visits a URL, opens an attachment or runs submitted content.
All output is guidance, not a guaranteed security verdict.
"""

from __future__ import annotations

import ipaddress
import re
from email import message_from_string
from email.utils import parseaddr
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

MAX_INPUT_CHARS = 8000
MAX_URL_CHARS = 2048

URL_REGEX = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'\)\]]+)""")

# ---------------------------------------------------------------- risk scale


def risk_level(score: int) -> str:
    score = max(0, min(100, int(score)))
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


# ---------------------------------------------------------------- input safety


def sanitize_text(text: str, max_chars: int = MAX_INPUT_CHARS) -> str:
    """Strip control characters and cap the length (input validation)."""
    if not isinstance(text, str):
        return ""
    cleaned = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return cleaned.strip()[:max_chars]


def redact_sensitive(text: str) -> str:
    """Mask card-like numbers and SSN-like patterns before text leaves the app."""
    text = re.sub(r"\b(?:\d[ -]?){13,19}\b", "[REDACTED-NUMBER]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED-ID]", text)
    return text


def extract_urls(text: str) -> list[str]:
    seen: list[str] = []
    for match in URL_REGEX.findall(text or ""):
        url = match.rstrip(".,;:!?")
        if url not in seen:
            seen.append(url)
    return seen[:25]


# ---------------------------------------------------------------- URL analysis

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "bl.ink",
    "t.ly", "lnkd.in", "s.id", "v.gd", "soo.gd",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml", "cf", "ga",
    "work", "support", "country", "kim", "loan", "men", "icu", "cam", "rest",
    "monster", "buzz", "surf",
}
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "com.pk", "org.pk", "edu.pk", "gov.pk", "co.jp", "com.br",
    "co.za", "com.sa", "com.tr", "com.mx", "co.nz", "com.sg", "com.my",
}
OFFICIAL_DOMAINS = {
    "paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com",
    "apple": "apple.com", "amazon": "amazon.com", "facebook": "facebook.com",
    "instagram": "instagram.com", "netflix": "netflix.com", "whatsapp": "whatsapp.com",
    "linkedin": "linkedin.com", "dropbox": "dropbox.com", "github": "github.com",
    "binance": "binance.com", "coinbase": "coinbase.com", "dhl": "dhl.com",
    "fedex": "fedex.com", "ups": "ups.com", "paytm": "paytm.com",
    "easypaisa": "easypaisa.com.pk", "jazzcash": "jazzcash.com.pk",
    "hbl": "hbl.com", "ubl": "ubl.com.pk", "chase": "chase.com",
    "wellsfargo": "wellsfargo.com", "bankofamerica": "bankofamerica.com",
    "outlook": "outlook.com", "office365": "office.com", "icloud": "icloud.com",
}
SUSPICIOUS_PARAMS = {
    "password", "passwd", "pwd", "otp", "pin", "token", "session", "sessionid",
    "ssn", "cvv", "card", "creditcard", "redirect", "redirect_uri", "return",
    "returnurl", "next", "url", "continue", "dest", "destination", "goto",
}
SUSPICIOUS_PATH_WORDS = {
    "login", "signin", "verify", "verification", "secure", "account", "update",
    "confirm", "wallet", "bank", "billing", "password", "recover", "unlock",
    "suspended", "validate",
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s"})


def _registered_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _parse_ip(host: str) -> Optional[str]:
    """Return a normalised IP string if the host is an IP in any common notation."""
    candidate = host.strip("[]")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    # Decimal / hex / octal single-number IPv4 (e.g. http://3232235777/).
    try:
        if re.fullmatch(r"0x[0-9a-f]+", candidate, re.I):
            return str(ipaddress.ip_address(int(candidate, 16)))
        if re.fullmatch(r"\d{8,10}", candidate):
            return str(ipaddress.ip_address(int(candidate)))
    except ValueError:
        pass
    return None


def analyze_url(raw_url: str) -> dict:
    """Heuristic URL analysis. Pure string work - the URL is never fetched."""
    url = sanitize_text(raw_url, MAX_URL_CHARS).strip()
    result: dict = {
        "valid": False, "url": url, "score": 0, "level": "Low",
        "signals": [],   # list of (severity, title, detail)
        "domain_info": {}, "positives": [], "error": "",
    }
    if not url:
        result["error"] = "Please enter a URL."
        return result
    if re.search(r"\s", url):
        result["error"] = "A URL cannot contain spaces. Paste only one URL."
        return result

    working = url if re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url) else "http://" + url
    assumed_scheme = working != url
    try:
        parsed = urlparse(working)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        result["error"] = "This does not look like a valid URL."
        return result

    if parsed.scheme.lower() not in ("http", "https"):
        result["error"] = (f"Unsupported scheme '{parsed.scheme}'. Only http and https "
                           "links can be analysed.")
        return result
    if not host or ("." not in host and not _parse_ip(host)):
        result["error"] = "This does not look like a valid URL (no proper domain found)."
        return result

    result["valid"] = True
    signals: list[tuple[str, str, str]] = []
    score = 0

    def add(points: int, severity: str, title: str, detail: str) -> None:
        nonlocal score
        score += points
        signals.append((severity, title, detail))

    # Scheme
    if parsed.scheme.lower() == "http":
        pts = 15 if not assumed_scheme else 10
        add(pts, "warning", "Not using HTTPS",
            "Traffic is not encrypted. Never enter passwords or payment details on HTTP pages.")
    else:
        result["positives"].append(
            "Uses HTTPS (encrypted connection). Note: HTTPS does NOT prove a site is safe - "
            "criminals use it too.")

    # IP address host
    ip = _parse_ip(host)
    if ip:
        add(30, "danger", "IP address instead of a domain name",
            f"The link points straight to {ip}. Legitimate services almost always use domain names.")
    else:
        # Userinfo trick  https://paypal.com@evil.com
        if parsed.username or "@" in parsed.netloc:
            add(30, "danger", "Credentials-style '@' in the address",
                "Text before '@' is ignored by browsers; the real destination is the part after it.")

        labels = host.split(".")
        tld = labels[-1]
        registered = _registered_domain(host)
        reg_label = registered.split(".")[0]
        subdomain_count = max(0, len(labels) - len(registered.split(".")))

        if subdomain_count >= 3:
            add(15, "warning", "Excessive subdomains",
                f"{subdomain_count} subdomain levels found. Attackers bury brand names in long subdomains.")
        if tld in SUSPICIOUS_TLDS:
            add(10, "warning", f"Domain ends in .{tld}",
                "This extension is frequently used in low-cost or abusive domains. Not proof of harm.")
        if registered in URL_SHORTENERS or host in URL_SHORTENERS:
            add(20, "warning", "URL shortening service",
                "The real destination is hidden. Use a link-expander you trust before opening it.")
        if host.startswith("xn--") or ".xn--" in host:
            add(25, "danger", "Punycode (internationalised) domain",
                "May be a look-alike using foreign characters (homograph attack).")
        if any(ord(ch) > 127 for ch in url):
            add(20, "warning", "Non-ASCII characters",
                "Unusual characters can imitate familiar letters.")
        if host.count("-") >= 3:
            add(10, "warning", "Many hyphens in the domain",
                "Long hyphenated names such as 'secure-login-update-account' are a common phishing style.")
        if len(host) > 40:
            add(8, "warning", "Very long domain name", f"{len(host)} characters.")
        digit_ratio = sum(c.isdigit() for c in reg_label) / max(1, len(reg_label))
        if digit_ratio > 0.4 and len(reg_label) > 5:
            add(8, "warning", "Domain name contains many digits",
                "Random-looking names with numbers are common for throw-away domains.")

        # Brand impersonation
        normalised_host = host.translate(_LEET)
        for brand, official in OFFICIAL_DOMAINS.items():
            if registered == official or registered.endswith("." + official):
                continue
            brand_in_host = brand in host
            lookalike = (brand in normalised_host and brand not in host) or \
                        (brand in reg_label.translate(_LEET) and reg_label != brand and
                         reg_label.translate(_LEET) != reg_label)
            if brand_in_host or lookalike:
                add(30, "danger", f"Possible imitation of '{brand}'",
                    f"The site's real domain is '{registered}', not '{official}'. "
                    "Misleading names are a classic phishing trick.")
                break

        result["domain_info"] = {
            "Hostname": host, "Registered domain": registered,
            "Top-level domain": f".{tld}", "Subdomain levels": subdomain_count,
        }

    if not result["domain_info"]:
        result["domain_info"] = {"Hostname": host, "Registered domain": "(IP address)",
                                 "Top-level domain": "-", "Subdomain levels": 0}

    if port and port not in (80, 443):
        add(10, "warning", f"Non-standard port ({port})",
            "Ordinary websites rarely use unusual ports.")
    result["domain_info"]["Scheme"] = parsed.scheme.lower()
    result["domain_info"]["Port"] = port or ("443" if parsed.scheme == "https" else "80")

    # Encoding / obfuscation
    pct = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if pct >= 5:
        add(12, "warning", "Heavy percent-encoding",
            f"{pct} encoded characters; encoding can hide the true destination.")
    if re.search(r"%(?:2f|5c|00|0d|0a)", url, re.I):
        add(10, "warning", "Encoded slashes or control characters",
            "Used to disguise paths or smuggle values.")
    path_part = working.split("://", 1)[1].split("?", 1)[0]
    if "//" in path_part:
        add(6, "warning", "Double slashes inside the path", "Can indicate a redirect trick.")
    if len(url) > 120:
        add(8, "warning", "Very long URL", f"{len(url)} characters; long URLs can hide the real target.")

    # Parameters
    params = {k.lower() for k in parse_qs(parsed.query, keep_blank_values=True)}
    flagged = sorted(params & SUSPICIOUS_PARAMS)
    if flagged:
        add(min(20, 8 + 4 * len(flagged)), "warning", "Sensitive-looking URL parameters",
            "Parameters found: " + ", ".join(flagged) + ". Real sites do not ask for secrets in the link.")
    embedded = re.search(r"(?i)[?&][^=]+=https?(?::|%3a)", url)
    if embedded:
        add(12, "warning", "Another URL is embedded in this link",
            "Open-redirect style links can bounce you to a different site.")

    path_words = {w for w in re.split(r"[^a-z]+", unquote(parsed.path).lower()) if w}
    flagged_words = sorted(path_words & SUSPICIOUS_PATH_WORDS)
    if len(flagged_words) >= 2:
        add(10, "warning", "Account-related keywords in the path",
            "Found: " + ", ".join(flagged_words) + ". Check that the domain truly belongs to the service.")

    score = max(0, min(100, score))
    result["score"] = score
    result["level"] = risk_level(score)
    result["signals"] = signals
    if not signals:
        result["positives"].append("No suspicious structural patterns were found.")
    return result


# ---------------------------------------------------------------- phishing rules

PHISHING_RULES: list[tuple[str, str, int, str]] = [
    # (category, regex, points, explanation)
    ("Credential request",
     r"(?i)\b(password|passcode|passwd|login details|username and password|pin code|security code|cvv|card number|account number)\b",
     20, "Asks for passwords, PINs or card/account details."),
    ("OTP request",
     r"(?i)\b(otp|one[- ]time (?:password|code|pin)|verification code|2fa code|authenticator code)\b",
     22, "Mentions one-time codes. Nobody legitimate will ask you to share these."),
    ("Urgency / threats",
     r"(?i)\b(urgent(?:ly)?|immediately|within \d+ ?(?:hours?|hrs?|minutes?|mins?)|act now|final notice|last warning|expires? (?:today|soon|in)|account (?:will be )?(?:suspended|blocked|closed|locked|terminated|disabled)|legal action|arrest|penalty|failure to comply)\b",
     16, "Uses pressure, deadlines or threats to rush you."),
    ("Payment request",
     r"(?i)\b(wire transfer|gift ?cards?|bitcoin|btc|crypto(?:currency)?|western union|send (?:money|payment)|pay (?:a )?(?:fee|fine)|processing fee|customs fee|advance fee|bank transfer|upi|easypaisa|jazzcash)\b",
     18, "Requests an unusual or hard-to-reverse payment."),
    ("Prize / reward lure",
     r"(?i)\b(you (?:have )?won|winner|lottery|prize|claim your|reward|congratulations|free gift|selected for|cash ?back|inheritance)\b",
     14, "Promises a prize or reward you did not ask for."),
    ("Account verification lure",
     r"(?i)\b(verify your (?:account|identity|details|information)|confirm your (?:account|identity|details)|unusual (?:sign[- ]?in|activity)|suspicious activity|security alert|update your (?:account|payment|billing)|re-?activate)\b",
     14, "Uses a 'verify/confirm your account' pretext."),
    ("Impersonation",
     r"(?i)\b(dear (?:customer|user|member|client)|valued customer|support team|security team|help ?desk|it department|bank (?:manager|team)|customer care|tax department|government|irs|fbi|police|courier|delivery (?:failed|attempt))\b",
     10, "Generic greeting or claims to be an authority/organisation."),
    ("Call-to-action link",
     r"(?i)\b(click (?:here|the link|below)|tap (?:here|the link)|follow (?:this|the) link|open (?:the )?attachment|log ?in (?:here|now)|download (?:the )?(?:file|attachment|invoice))\b",
     10, "Pushes you to click or open something."),
    ("Secrecy request",
     r"(?i)\b(do not tell|don'?t tell|keep (?:this )?(?:secret|confidential)|tell no one|do not share this)\b",
     10, "Asks you to keep it secret from family, colleagues or the bank."),
    ("Remote access request",
     r"(?i)\b(anydesk|teamviewer|remote access|screen ?share|install (?:this )?(?:app|software|apk))\b",
     16, "Asks you to install remote-access tools or apps."),
]


def analyze_phishing_rules(text: str) -> dict:
    """Rule-based phishing scoring on plain text. Returns score, signals, URL results."""
    text = sanitize_text(text)
    signals: list[tuple[str, str, str]] = []
    score = 0
    for category, pattern, points, explanation in PHISHING_RULES:
        hits = re.findall(pattern, text)
        if hits:
            score += points
            sample = hits[0] if isinstance(hits[0], str) else hits[0][0]
            signals.append(("warning", category, f"{explanation} (e.g. \"{sample.strip()[:40]}\")"))

    urls = extract_urls(text)
    url_results = []
    for url in urls[:10]:
        res = analyze_url(url)
        if res["valid"]:
            url_results.append(res)
    if urls:
        worst = max((r["score"] for r in url_results), default=0)
        if worst >= 25:
            score += min(30, worst // 2 + 10)
            signals.append(("danger", "Suspicious link(s)",
                            f"{sum(1 for r in url_results if r['score'] >= 25)} of {len(urls)} link(s) "
                            "show risky characteristics (see the link table below)."))
        elif any(r["score"] > 0 for r in url_results):
            score += 5
        # Link plus urgency/credentials is the classic combination.
        if len(signals) >= 2 and worst >= 15:
            score += 8

    letters = [c for c in text if c.isalpha()]
    if len(letters) > 30 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        score += 6
        signals.append(("warning", "Excessive capital letters", "SHOUTING text is a common pressure tactic."))
    if len(re.findall(r"!{2,}", text)):
        score += 4
        signals.append(("warning", "Repeated exclamation marks", "Overly dramatic punctuation."))

    score = max(0, min(100, score))
    return {"score": score, "signals": signals, "urls": urls, "url_results": url_results}


# ---------------------------------------------------------------- email analysis

DANGEROUS_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".msi", ".js", ".jse", ".vbs",
    ".vbe", ".wsf", ".ps1", ".jar", ".apk", ".iso", ".img", ".lnk", ".hta", ".dll",
    ".docm", ".xlsm", ".pptm", ".html", ".htm", ".zip", ".rar", ".7z",
)
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
             "proton.me", "protonmail.com", "icloud.com", "mail.com", "gmx.com"}


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >") if "@" in address else ""


def analyze_email_rules(raw: str) -> dict:
    """Analyse pasted email text (with or without headers). Offline and passive."""
    raw = sanitize_text(raw, 20000)
    signals: list[tuple[str, str, str]] = []
    score = 0
    info: dict = {}

    # Split headers from body when the paste looks like a raw email.
    looks_like_headers = bool(re.search(r"(?im)^(from|subject|reply-to|return-path|received|to|date):", raw))
    header_text, body = ("", raw)
    if looks_like_headers:
        parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
        header_text = parts[0]
        body = parts[1] if len(parts) > 1 else ""
    msg = message_from_string(header_text) if header_text else None

    if msg is not None:
        from_name, from_addr = parseaddr(msg.get("From", ""))
        _, reply_addr = parseaddr(msg.get("Reply-To", ""))
        _, return_addr = parseaddr(msg.get("Return-Path", ""))
        info.update({"From": msg.get("From", "-"), "Reply-To": msg.get("Reply-To", "-"),
                     "Return-Path": msg.get("Return-Path", "-"), "Subject": msg.get("Subject", "-")})
        from_dom, reply_dom, ret_dom = _domain_of(from_addr), _domain_of(reply_addr), _domain_of(return_addr)

        if reply_dom and from_dom and reply_dom != from_dom:
            score += 25
            signals.append(("danger", "Reply-To mismatch",
                            f"Replies go to @{reply_dom} but the sender is @{from_dom}."))
        if ret_dom and from_dom and _registered_domain(ret_dom) != _registered_domain(from_dom):
            score += 12
            signals.append(("warning", "Return-Path differs from sender",
                            f"Bounce address domain (@{ret_dom}) does not match @{from_dom}. "
                            "This can be legitimate for mailing services."))
        name_email = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", from_name or "")
        if name_email and from_dom and name_email.group(1).lower() != from_dom:
            score += 25
            signals.append(("danger", "Display name shows a different address",
                            f"The name shows @{name_email.group(1)} but the real sender is @{from_dom}."))
        lowered_name = (from_name or "").lower()
        for brand, official in OFFICIAL_DOMAINS.items():
            if brand in lowered_name and from_dom and not (
                    _registered_domain(from_dom) == official):
                if from_dom in FREE_MAIL:
                    detail = f"A '{brand}' display name is sent from a free mail service (@{from_dom})."
                else:
                    detail = f"A '{brand}' display name is sent from @{from_dom}, not {official}."
                score += 22
                signals.append(("danger", "Possible sender impersonation", detail))
                break

        auth = " ".join(msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []))
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"(?i)\b{mech}=(\w+)", auth) or (
                re.match(r"(?i)\s*(fail|softfail|none|pass)", msg.get("Received-SPF", "")) if mech == "spf" else None)
            if m:
                verdict = m.group(1).lower()
                if verdict in ("fail", "softfail", "none", "permerror", "temperror"):
                    score += 14
                    signals.append(("warning", f"{mech.upper()} check: {verdict}",
                                    "Email authentication did not pass; the sender may be spoofed."))
                elif verdict == "pass":
                    info[f"{mech.upper()}"] = "pass"
        if not auth:
            info["Authentication results"] = "Not provided (paste full headers for deeper checks)"

    # Body analysis using phishing rules
    rules = analyze_phishing_rules(body if body else raw)
    score += int(rules["score"] * 0.85)
    signals.extend(rules["signals"])

    # Attachments mentioned
    attach_hits = set()
    for m in re.finditer(r"(?i)\b[\w\-. ]{1,60}?(\.[a-z0-9]{2,5})(?:\.([a-z0-9]{2,5}))?\b", raw):
        ext1, ext2 = (m.group(1) or "").lower(), ("." + m.group(2).lower()) if m.group(2) else ""
        for ext in (ext1, ext2):
            if ext in DANGEROUS_EXTENSIONS and re.search(r"(?i)attach|file|download|invoice|open|enclosed|filename|name=", raw):
                attach_hits.add(m.group(0).strip()[:60])
    double_ext = re.findall(r"(?i)\b[\w\-]+\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|lnk|html?)\b", raw)
    if double_ext:
        score += 30
        signals.append(("danger", "Double file extension",
                        f"'{double_ext[0]}' pretends to be a document but is an executable type."))
    elif attach_hits:
        score += 18
        signals.append(("warning", "Risky attachment type mentioned",
                        "Mentions file types commonly used to deliver malware: "
                        + ", ".join(sorted(attach_hits)[:3]) + ". Never open unexpected attachments."))

    # HTML link text vs real target
    for href, text in re.findall(r'(?is)<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', raw)[:20]:
        visible = re.sub(r"<[^>]+>", "", text).strip()
        vis_url = URL_REGEX.search(visible)
        if vis_url:
            host_vis = (urlparse(vis_url.group(1) if "://" in vis_url.group(1) else "http://" + vis_url.group(1)).hostname or "")
            host_real = urlparse(href).hostname or ""
            if host_vis and host_real and _registered_domain(host_vis) != _registered_domain(host_real):
                score += 28
                signals.append(("danger", "Link text does not match link target",
                                f"Shows '{host_vis}' but actually goes to '{host_real}'."))
                break

    score = max(0, min(100, score))
    return {"score": score, "signals": signals, "info": info,
            "urls": rules["urls"], "url_results": rules["url_results"]}


def merge_signals(*signal_lists) -> list[tuple[str, str, str]]:
    merged: list[tuple[str, str, str]] = []
    seen = set()
    for signals in signal_lists:
        for sev, title, detail in signals:
            key = title.lower()
            if key not in seen:
                seen.add(key)
                merged.append((sev, title, detail))
    return merged


def recommended_actions(level: str, kind: str = "message") -> list[str]:
    """Plain-language next steps that match the risk level."""
    common = [
        "Do not share passwords, OTPs, PINs or card details with anyone who contacts you first.",
        "Verify using the organisation's official website or phone number - not the contact details in the message.",
    ]
    if level in ("Critical", "High"):
        first = [
            f"Do not click links, open attachments or reply to this {kind}.",
            "Report it as phishing/spam in your mail or messaging app, then delete it.",
            "If you already entered a password, change it immediately and enable two-factor authentication.",
            "If you shared payment details, contact your bank right away.",
        ]
    elif level == "Medium":
        first = [
            f"Treat this {kind} with caution and do not click anything until you have verified it.",
            "Look up the sender independently and ask them directly if the request is genuine.",
        ]
    else:
        first = [
            "No strong warning signs were found, but stay alert - automated checks can miss things.",
        ]
    return first + common
