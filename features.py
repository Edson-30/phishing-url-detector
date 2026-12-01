"""Lexical / host-based feature extraction for URLs.

Only the URL string is analysed (no network requests), so inspecting a
suspicious link is safe: the page is never visited.
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "bank",
    "confirm", "password", "paypal", "webscr", "billing", "wallet",
    "support", "suspend", "unlock", "invoice", "free", "bonus",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
}
RISKY_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link",
    "work", "zip", "country", "support", "icu", "rest", "cyou",
}
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length",
    "num_dots", "num_hyphens", "num_underscores", "num_slashes",
    "num_digits", "digit_ratio", "num_special_chars", "num_params",
    "num_subdomains", "has_ip_host", "has_at_symbol", "has_https",
    "has_port", "double_slash_in_path", "is_shortener", "risky_tld",
    "suspicious_word_count", "brand_in_subdomain_or_path",
    "hex_encoded_chars", "url_entropy", "host_entropy",
    "longest_host_token", "punycode",
]

BRANDS = ["paypal", "apple", "google", "microsoft", "amazon", "netflix",
          "facebook", "instagram", "ebay", "dhl", "fedex", "chase", "wellsfargo"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def extract_features(url: str) -> dict:
    url = normalize(url)
    p = urlparse(url)
    host = (p.hostname or "").lower()
    path, query = p.path or "", p.query or ""
    parts = host.split(".") if host else []
    tld = parts[-1] if parts else ""
    # registered domain approx = last two labels
    subdomains = parts[:-2] if len(parts) > 2 else []
    lowered = url.lower()
    registered = ".".join(parts[-2:]) if len(parts) >= 2 else host

    brand_hit = 0
    for b in BRANDS:
        in_sub = any(b in s for s in subdomains)
        in_path = b in path.lower()
        in_domain_label = b in (parts[-2] if len(parts) >= 2 else "")
        # brand mentioned but NOT the genuine registered domain (b.com)
        if (in_sub or in_path or in_domain_label) and registered != f"{b}.com":
            brand_hit = 1
            break

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_digits": sum(c.isdigit() for c in url),
        "digit_ratio": sum(c.isdigit() for c in url) / max(len(url), 1),
        "num_special_chars": sum(not c.isalnum() for c in url),
        "num_params": len([q for q in query.split("&") if q]),
        "num_subdomains": len(subdomains),
        "has_ip_host": int(bool(IP_RE.match(host))),
        "has_at_symbol": int("@" in url),
        "has_https": int(p.scheme == "https"),
        "has_port": int(p.port is not None) if _safe_port(p) else 0,
        "double_slash_in_path": int("//" in path),
        "is_shortener": int(host in SHORTENERS),
        "risky_tld": int(tld in RISKY_TLDS),
        "suspicious_word_count": sum(w in lowered for w in SUSPICIOUS_WORDS),
        "brand_in_subdomain_or_path": brand_hit,
        "hex_encoded_chars": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "url_entropy": _entropy(url),
        "host_entropy": _entropy(host),
        "longest_host_token": max((len(t) for t in re.split(r"[.\-]", host) if t), default=0),
        "punycode": int("xn--" in host),
    }


def _safe_port(p):
    try:
        return p.port
    except ValueError:
        return None


def explain(feats: dict) -> list[tuple[str, str]]:
    """Human-readable red / green flags. Returns [(level, message)]."""
    out = []
    add = lambda lvl, msg: out.append((lvl, msg))
    if feats["has_ip_host"]: add("risk", "Uses a raw IP address instead of a domain name")
    if feats["has_at_symbol"]: add("risk", "Contains '@' – browsers ignore everything before it, a classic trick")
    if feats["is_shortener"]: add("risk", "Link shortener hides the real destination")
    if feats["risky_tld"]: add("risk", "Top-level domain is frequently abused for phishing")
    if feats["brand_in_subdomain_or_path"]: add("risk", "Mentions a well-known brand but is not that brand's real domain")
    if feats["suspicious_word_count"] >= 2: add("risk", f"{feats['suspicious_word_count']} phishing-style keywords (login, verify, secure, ...)")
    if feats["num_subdomains"] >= 3: add("risk", f"Unusually many subdomains ({feats['num_subdomains']})")
    if feats["url_length"] > 75: add("risk", f"Very long URL ({feats['url_length']} chars)")
    if feats["num_hyphens"] >= 3: add("risk", "Many hyphens in the URL")
    if feats["punycode"]: add("risk", "Punycode (xn--) host – possible look-alike characters")
    if feats["hex_encoded_chars"] >= 3: add("risk", "Heavy percent-encoding may be obfuscating the URL")
    if feats["has_port"]: add("risk", "Non-standard port specified")
    if not feats["has_https"]: add("risk", "Not using HTTPS")
    else: add("ok", "Uses HTTPS (note: phishing sites can use HTTPS too)")
    if not any(l == "risk" for l, _ in out): add("ok", "No common lexical red flags found")
    return out
