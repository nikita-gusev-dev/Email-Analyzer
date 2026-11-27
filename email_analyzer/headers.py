import re
from typing import List, Dict, Any


def analyze_received_chain(received: List[str]) -> Dict[str, Any]:
    hops = []
    for h in received:
        ips = re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", h)
        from_match = re.search(r"from\s+([\w.\-]+)", h, re.I)
        hops.append({
            "raw": h.strip(),
            "from_host": from_match.group(1) if from_match else None,
            "ips": ips,
        })
    return {
        "hop_count": len(hops),
        "hops": hops,
        "originating_ip": hops[-1]["ips"][0] if hops and hops[-1]["ips"] else None,
    }


def analyze_headers(headers: Dict[str, Any]) -> Dict[str, Any]:
    findings = []
    reply_to = headers.get("reply_to", "") or ""
    from_field = headers.get("from", "") or ""

    if reply_to and from_field:
        from_email = re.search(r"<([^>]+)>", from_field)
        reply_email = re.search(r"<([^>]+)>", reply_to)
        if from_email and reply_email:
            if from_email.group(1).lower() != reply_email.group(1).lower():
                findings.append({
                    "type": "reply_to_mismatch",
                    "severity": "medium",
                    "detail": f"Reply-To ({reply_email.group(1)}) != From ({from_email.group(1)})",
                })

    xmailer = (headers.get("x_mailer") or "").lower()
    suspicious_mailers = ["phpmailer", "python", "massmailer", "bulk"]
    if any(s in xmailer for s in suspicious_mailers):
        findings.append({
            "type": "suspicious_xmailer",
            "severity": "low",
            "detail": f"X-Mailer выглядит подозрительно: {headers.get('x_mailer')}",
        })

    subject = headers.get("subject", "") or ""
    if len(subject) > 200:
        findings.append({
            "type": "long_subject",
            "severity": "low",
            "detail": "Длина темы > 200 символов",
        })

    return {
        "received_chain": analyze_received_chain(headers.get("received", [])),
        "findings": findings,
    }