import re
from urllib.parse import urlparse
from typing import List, Dict, Any

try:
    import tldextract
except ImportError:
    tldextract = None

SUSPICIOUS_TLDS = {"xyz", "top", "club", "work", "click", "country", "stream",
                   "download", "loan", "racing", "win", "bid", "cricket", "gq", "tk"}

FREE_HOSTING = {"pastebin.com", "hastebin.com", "ghostbin.com", "dropbox.com/s/",
                "drive.google.com", "docs.google.com/spreadsheets/d", "file.io", "transfer.sh"}


URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "surl.li"}


IP_PATTERN = re.compile(r"^https?://\d{1,3}(\.\d{1,3}){3}")


URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def extract_urls(text: str) -> List[str]:
    hrefs = re.findall(r'href=["\']([^"\']+)["\']', text or "", re.I)
    plain = URL_PATTERN.findall(text or "")
    return list({*hrefs, *plain})


def analyze_url(url: str) -> Dict[str, Any]:
    flags = []
    try:
        parsed = urlparse(url if "://" in url else f"http://{url}")
    except Exception:
        return {"url": url, "flags": ["parse_error"]}

    host = (parsed.hostname or "").lower()

    if IP_PATTERN.match(url):
        flags.append("ip_in_url")

    if tldextract:
        ext = tldextract.extract(host)
        if ext.suffix.lower() in SUSPICIOUS_TLDS:
            flags.append(f"suspicious_tld:{ext.suffix}")
    else:
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            flags.append(f"suspicious_tld:{tld}")

    if host in URL_SHORTENERS:
        flags.append("url_shortener")

    for fh in FREE_HOSTING:
        if fh in url.lower():
            flags.append("free_file_hosting")
            break

    if host.count(".") >= 3:
        flags.append("many_subdomains")

    keywords = ["login", "verify", "account", "secure", "update", "bank", "paypal"]
    if any(k in host for k in keywords):
        flags.append("suspicious_keywords")

    if "xn--" in host:
        flags.append("punycode_idn")

    if len(url) > 150:
        flags.append("long_url")

    if "@" in parsed.netloc:
        flags.append("at_in_url")

    return {"url": url, "host": host, "flags": flags}


def analyze_urls_in_body(body: Dict[str, str]) -> Dict[str, Any]:
    text = (body.get("text") or "") + "\n" + (body.get("html") or "")
    urls = extract_urls(text)
    analyzed = [analyze_url(u) for u in urls]

    findings = []
    for a in analyzed:
        if a["flags"]:
            severity = "high" if any(f in ("ip_in_url", "at_in_url", "punycode_idn") for f in a["flags"]) else "medium"
            findings.append({
                "type": "suspicious_url",
                "severity": severity,
                "detail": f"{a['url'][:100]} — flags: {', '.join(a['flags'])}",
            })

    return {"urls": analyzed, "url_count": len(urls), "findings": findings}