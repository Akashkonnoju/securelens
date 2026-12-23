#!/usr/bin/env python3
"""Collect defensive response header observations from ONE authorized HTTPS origin.
No crawling, redirects, authentication, cookies sent, or response body read.
"""
import argparse
import http.client
import re
import ssl
import sys
from urllib.parse import urlsplit

ALLOWED = {
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy", "set-cookie",
    "content-type",
}
MAX_OUTPUT = 65536


def parse_origin(value: str) -> str:
    if any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Origin cannot contain spaces or control characters.")
    parsed = urlsplit(value)
    if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or parsed.port not in (None, 443)):
        raise ValueError("Use an HTTPS origin only, e.g. https://example.com/ (no credentials, paths, queries or custom ports).")
    host = parsed.hostname.encode("idna").decode("ascii")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]{0,62}",host):
        raise ValueError("Use a DNS hostname, not an IP address or local hostname.")
    return host


def redact_cookie(value: str) -> str:
    # Do not preserve cookie names, values, domains, or unrelated attributes.
    attrs = []
    for part in value.split(";")[1:]:
        part = part.strip()
        if part.lower() in ("secure", "httponly"):
            attrs.append(part)
        elif re.fullmatch(r"samesite\s*=\s*(lax|strict|none)", part, re.I):
            attrs.append(part)
    return "example=REDACTED" + "".join("; " + p for p in attrs)


def collect(origin: str) -> tuple[str, str]:
    host = parse_origin(origin)
    conn = http.client.HTTPSConnection(host, 443, timeout=10, context=ssl.create_default_context())
    try:
        conn.connect()
        cert = conn.sock.getpeercert()
        tls = conn.sock.version()
        conn.request("HEAD", "/", headers={"User-Agent": "SecureLens/1.0 (authorized defensive header review)", "Connection": "close"})
        response = conn.getresponse()
        lines = [f"HTTP/1.1 {response.status}"]
        for name, value in response.getheaders():
            low = name.lower()
            if low not in ALLOWED or "\r" in value or "\n" in value:
                continue
            if low == "set-cookie":
                value = redact_cookie(value)
            if low.startswith("content-security-policy"):
                value = re.sub(r"'nonce-[^']+'", "'nonce-REDACTED'", value, flags=re.I)
            lines.append(f"{name}: {value}")
        if len(lines) == 1:
            # A benign marker allows analysis of responses without any recognized headers.
            lines.append("X-SecureLens-Observation: no reviewed fields returned")
        result = "\n".join(lines)
        if len(result) > MAX_OUTPUT:
            raise ValueError("Response header output exceeds 64 KB.")
        expiry = cert.get("notAfter", "unknown")
        info = f"HTTPS certificate validated by the local trust store; protocol {tls}; certificate expiry {expiry}. HTTP {response.status}. No redirects followed."
        return result, info
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Authorized HTTPS origin, e.g. https://example.com")
    parser.add_argument("--authorized", action="store_true", help="Confirm ownership or explicit authorization")
    args = parser.parse_args()
    if not args.authorized:
        parser.error("Use --authorized only for a website you own or have explicit permission to review.")
    try:
        headers, info = collect(args.origin)
        print(info, file=sys.stderr, flush=True)
        print(headers)
        return 0
    except (ValueError, OSError, http.client.HTTPException) as error:
        print(f"Collection failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
