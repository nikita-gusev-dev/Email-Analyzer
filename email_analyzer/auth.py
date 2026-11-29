import re
from typing import Dict, Any, List


def parse_auth_results(auth_headers: List[str]) -> Dict[str, Any]:
    results = {"spf": None, "dkim": [], "dmarc": None, "raw": auth_headers}
    joined = " ".join(auth_headers).lower()

    spf = re.search(
        r"spf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)",
        joined,
    )
    if spf:
        results["spf"] = spf.group(1)

    for m in re.finditer(
        r"dkim\s*=\s*(pass|fail|neutral|none|temperror|permerror)"
        r"(?:\s+header\.i=@?([\w.\-]+))?",
        joined,
    ):
        results["dkim"].append({
            "result": m.group(1),
            "domain": m.group(2),
        })

    dmarc = re.search(
        r"dmarc\s*=\s*(pass|fail|bestguesspass|none|policy|temperror|permerror)",
        joined,
    )
    if dmarc:
        results["dmarc"] = dmarc.group(1)

    return results


def evaluate_auth(auth: Dict[str, Any]) -> Dict[str, Any]:
    findings = []

    if auth["spf"] in ("fail", "softfail"):
        findings.append({
            "type": "spf_fail",
            "severity": "high" if auth["spf"] == "fail" else "medium",
            "detail": f"SPF: {auth['spf']}",
        })
    elif auth["spf"] is None:
        findings.append({
            "type": "spf_missing",
            "severity": "medium",
            "detail": "SPF-результат отсутствует",
        })

    if not auth["dkim"]:
        findings.append({
            "type": "dkim_missing",
            "severity": "medium",
            "detail": "DKIM-подпись отсутствует",
        })
    else:
        for d in auth["dkim"]:
            if d["result"] == "fail":
                findings.append({
                    "type": "dkim_fail",
                    "severity": "high",
                    "detail": f"DKIM failed for {d['domain'] or 'unknown'}",
                })

    if auth["dmarc"] in ("fail", "none"):
        findings.append({
            "type": "dmarc_issue",
            "severity": "high" if auth["dmarc"] == "fail" else "low",
            "detail": f"DMARC: {auth['dmarc']}",
        })
    elif auth["dmarc"] is None:
        findings.append({
            "type": "dmarc_missing",
            "severity": "medium",
            "detail": "DMARC-результат отсутствует",
        })

    return {"auth": auth, "findings": findings}