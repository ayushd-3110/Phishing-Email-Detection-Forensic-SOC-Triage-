"""Inspect EML headers, HTTP(S) links and attachment metadata offline."""
import argparse
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

HEADERS = (
    "From", "To", "Reply-To", "Return-Path", "Subject", "Date",
    "Message-ID", "Received", "Authentication-Results", "DKIM-Signature",
)
URL = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)


class HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in {"href", "src", "action"} and value:
                self.links.extend(URL.findall(value))


def defang(value):
    value = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    value = re.sub(r"^http://", "hxxp://", value, flags=re.IGNORECASE)
    return value.replace(".", "[.]")


def inspect(raw):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    links = set()
    attachments = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        content_type = part.get_content_type()
        payload = part.get_payload(decode=True) or b""
        if filename or part.get_content_disposition() == "attachment":
            attachments.append({
                "name": filename,
                "declared_type": content_type,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        elif content_type in {"text/plain", "text/html"}:
            try:
                body = payload.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                body = payload.decode("utf-8", "replace")
            if content_type == "text/html":
                parser = HTMLLinks()
                parser.feed(body)
                links.update(parser.links)
            else:
                links.update(URL.findall(body))
    return {
        "eml_sha256": hashlib.sha256(raw).hexdigest(),
        "headers": {name: [str(v) for v in message.get_all(name, [])] for name in HEADERS},
        "defanged_urls": sorted({defang(link.rstrip(".,);")) for link in links}),
        "attachments": attachments,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("eml", type=Path)
    args = cli.parse_args()
    if args.eml.stat().st_size > 25 * 1024 * 1024:
        cli.error("EML exceeds the 25 MiB local inspection limit")
    print(json.dumps(inspect(args.eml.read_bytes()), indent=2, ensure_ascii=True))
