"""Shared HTTP transport for provider adapters: standard library, no redirects, bounded replies."""

from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

from veritriage.llm.client import ModelError

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
ALLOWED_SCHEMES = ("http", "https")

# (url, headers, body, timeout in seconds) -> (HTTP status, raw reply bytes)
Transport = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. A 3xx comes back as an error, and the key is not resent elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


def default_transport(
    url: str, headers: dict[str, str], body: bytes, timeout_s: float
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with _OPENER.open(request, timeout=timeout_s) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        return error.code, b""  # the body of an error reply is never used, so it is not read


def validate_base_url(url: str) -> str:
    """Require an http or https base URL and return it without a trailing slash."""
    if urlsplit(url).scheme not in ALLOWED_SCHEMES:
        raise ModelError("the base URL must use http or https")
    return url.rstrip("/")


def send(
    url: str,
    headers: dict[str, str],
    body: bytes,
    timeout_s: float,
    transport: Transport,
) -> bytes:
    """POST one body and return the raw reply, refusing failures and oversized replies."""
    if not all(value.isascii() and value.isprintable() for value in headers.values()):
        raise ModelError("a request header is not valid")  # http.client would print it, key and all
    try:
        status, raw = transport(url, headers, body, timeout_s)
    except (OSError, http.client.HTTPException):  # the second covers a reply cut off midway
        raise ModelError("the model endpoint could not be reached") from None
    if not 200 <= status < 300:
        raise ModelError(f"the model endpoint answered HTTP {status}")
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ModelError("the model reply is larger than the size limit")
    return raw
