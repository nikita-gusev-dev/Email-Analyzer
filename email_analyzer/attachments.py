from typing import List, Dict, Any

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "ps1", "psm1", "msi", "dll", "cpl", "hta", "reg",
    "lnk", "inf", "docm", "xlsm", "pptm", "rtf",
}


def analyze_attachment(att: Dict[str, Any]) -> Dict[str, Any]:
    filename = (att.get("filename") or "").lower()
    ext = filename.rsplit(".", 1)[-1] if "." in filename else ""
    flags = []

    if ext in DANGEROUS_EXTENSIONS:
        flags.append(f"dangerous_ext:{ext}")

    parts = filename.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in {
        f"{a}.{b}" for a in ("doc", "pdf", "jpg", "txt") for b in DANGEROUS_EXTENSIONS
    }:
        flags.append("double_extension")

    suspicious_mime = {
        "application/x-msdownload", "application/x-executable",
        "application/x-dosexec", "application/octet-stream"
    }
    if att.get("content_type") in suspicious_mime and ext not in ("zip", "rar", "7z"):
        flags.append("suspicious_mime")

    if att.get("size", 0) > 10 * 1024 * 1024:
        flags.append("large_file")

    if ext in ("exe", "scr") and 0 < att.get("size", 0) < 1024:
        flags.append("tiny_executable")

    if any(filename.endswith(e) for e in (".zip", ".rar", ".7z")):
        flags.append("archive")

    return {
        "filename": att.get("filename"),
        "content_type": att.get("content_type"),
        "size": att.get("size"),
        "flags": flags,
    }


def analyze_attachments(attachments: List[Dict[str, Any]]) -> Dict[str, Any]:
    analyzed = [analyze_attachment(a) for a in attachments]
    findings = []
    for a in analyzed:
        if a["flags"]:
            severity = "critical" if any(
                "dangerous_ext" in f or "double_extension" in f for f in a["flags"]
            ) else "medium"
            findings.append({
                "type": "suspicious_attachment",
                "severity": severity,
                "detail": f"{a['filename']} ({a['content_type']}, {a['size']}B) — {', '.join(a['flags'])}",
            })
    return {"attachments": analyzed, "count": len(attachments), "findings": findings}