#!/usr/bin/env python3
"""
B12 application challenge submission script.

- Builds a canonical JSON body (sorted keys, compact separators, UTF-8)
- Computes HMAC-SHA256 signature over the raw UTF-8 JSON bytes
- POSTs to https://b12.io/apply/submission
- Prints the returned "receipt" on success
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request


SUBMISSION_URL = "https://b12.io/apply/submission"
DEFAULT_SIGNING_SECRET = "hello-there-from-b12"


def iso8601_utc_now_ms() -> str:
    """
    Return an ISO 8601 timestamp in UTC with milliseconds, ending in 'Z',
    e.g. '2026-01-06T16:59:37.571Z'
    """
    now = dt.datetime.now(dt.timezone.utc)
    # timespec="milliseconds" gives three digits for fractional seconds
    return now.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json_bytes(payload: dict) -> bytes:
    """
    Canonicalize JSON exactly as they request:
    - keys sorted alphabetically
    - compact separators (no whitespace)
    - UTF-8 encoded bytes

    json.dumps returns a str; we encode to bytes for signing + HTTP body.
    """
    body_str = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return body_str.encode("utf-8")


def hmac_sha256_header(body: bytes, secret: str) -> str:
    """
    Compute HMAC-SHA256 over the raw request body bytes and format header value:
      sha256={hex-digest}
    """
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def post_submission(body: bytes, signature_header_value: str) -> dict:
    """
    Send the POST request with JSON body and X-Signature-256 header.
    Returns parsed JSON response dict on HTTP 200.
    """
    req = urllib.request.Request(
        SUBMISSION_URL,
        data=body,  # bytes
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Signature-256": signature_header_value,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")
            # Expecting JSON like {"success": true, "receipt": "..."}
            return json.loads(resp_body)
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace") if e.fp else ""
        raise RuntimeError(
            f"HTTPError {e.code} {e.reason}. Response body: {err_body}"
        ) from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"URLError: {e}") from e


def require_env(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        raise RuntimeError(
            f"Missing required env var {name}. "
            f"Set it in the GitHub Action step env: or in repository secrets."
        )
    return v


def main() -> int:
    """
    Expected env vars (we wire these up from the GitHub Action):
      - B12_NAME
      - B12_EMAIL
      - B12_RESUME_LINK
      - B12_REPOSITORY_LINK
      - B12_ACTION_RUN_LINK

    Optional:
      - B12_SIGNING_SECRET (defaults to hello-there-from-b12)
    """
    name = require_env("B12_NAME")
    email = require_env("B12_EMAIL")
    resume_link = require_env("B12_RESUME_LINK")
    repository_link = require_env("B12_REPOSITORY_LINK")
    action_run_link = require_env("B12_ACTION_RUN_LINK")

    signing_secret = os.environ.get("B12_SIGNING_SECRET", DEFAULT_SIGNING_SECRET)

    payload = {
        "timestamp": iso8601_utc_now_ms(),
        "name": name,
        "email": email,
        "resume_link": resume_link,
        "repository_link": repository_link,
        "action_run_link": action_run_link,
    }

    body = canonical_json_bytes(payload)
    sig = hmac_sha256_header(body, signing_secret)

    response = post_submission(body, sig)

    # print the receipt in CI task output.
    if response.get("success") is True and "receipt" in response:
        print(response["receipt"])
        return 0

    # If we got an unexpected response, fail loudly so you see it in logs.
    print("Unexpected response:", response, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
