from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from pathlib import Path
from typing import List, Dict, Any


def parse_eml(path: str | Path) -> EmailMessage:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Файл не найден: {path}")
    with path.open("rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    return msg


def extract_headers(msg: EmailMessage) -> Dict[str, Any]:
    headers = {
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "reply_to": msg.get("Reply-To", ""),
        "subject": msg.get("Subject", ""),
        "date": msg.get("Date", ""),
        "message_id": msg.get("Message-ID", ""),
        "return_path": msg.get("Return-Path", ""),
        "x_mailer": msg.get("X-Mailer", ""),
        "received": msg.get_all("Received", []),
        "authentication_results": msg.get_all("Authentication-Results", []),
    }
    return headers


def extract_body(msg: EmailMessage) -> Dict[str, str]:
    body = {"text": "", "html": ""}
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain" and not body["text"]:
                body["text"] = part.get_content()
            elif ctype == "text/html" and not body["html"]:
                body["html"] = part.get_content()
    else:
        ctype = msg.get_content_type()
        if ctype == "text/plain":
            body["text"] = msg.get_content()
        elif ctype == "text/html":
            body["html"] = msg.get_content()
    return body


def extract_attachments(msg: EmailMessage) -> List[Dict[str, Any]]:
    attachments = []
    for part in msg.walk():
        disposition = str(part.get("Content-Disposition", ""))
        if "attachment" in disposition.lower() or part.get_filename():
            attachments.append({
                "filename": part.get_filename() or "unnamed",
                "content_type": part.get_content_type(),
                "size": len(part.get_payload(decode=True) or b""),
                "payload": part.get_payload(decode=True),
            })
    return attachments