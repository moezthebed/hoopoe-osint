"""One bounded HTTPS GET. No other request can be made from this package."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

USER_AGENT = f"hoopoe-osint/{__version__}"
MAX_BODY = 8 * 1024 * 1024


class NetError(Exception):
    """A lookup failed. The message never contains a URL, because a URL can contain a key."""


class SlowError(NetError):
    """The source did not answer in time. Not retried: asking a struggling site again rarely helps."""


def _leads_inside(host: str) -> bool:
    """Whether a name points to a private address. A source should never send us there."""
    try:
        found = {str(item[4][0]).partition("%")[0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    except OSError:
        raise NetError("the source redirected to a name that does not exist") from None
    return any(not ipaddress.ip_address(address).is_global for address in found)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise NetError("the source tried to redirect the request")


class _PublicHttpsRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        host = parts.hostname or ""
        try:
            literal = ipaddress.ip_address(host) is not None
        except ValueError:
            literal = False
        if parts.scheme != "https" or literal or "." not in host or host.endswith((".local", ".internal")) or _leads_inside(host):
            raise NetError("the source redirected somewhere that is not a public HTTPS site")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _once(url: str, headers: dict[str, str], redirects: bool, timeout: float) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _PublicHttpsRedirect() if redirects else _NoRedirect())
    deadline = time.monotonic() + timeout
    try:
        with opener.open(urllib.request.Request(url, headers=headers), timeout=min(12.0, timeout)) as response:
            body = bytearray()
            while chunk := response.read1(65536):
                body.extend(chunk)
                if len(body) > MAX_BODY:
                    raise NetError("the answer was too large")
                if time.monotonic() > deadline:
                    raise SlowError("the source was too slow")
            return response.status, bytes(body)
    except urllib.error.HTTPError as exc:
        with exc:
            try:
                return exc.code, exc.read(65536)
            except OSError:
                return exc.code, b""
    except (TimeoutError, urllib.error.URLError, ssl.SSLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            raise SlowError("the source did not answer in time") from None
        raise NetError(f"could not reach the source ({type(reason).__name__})") from None


def get(url: str, headers: dict[str, str] | None = None, *, redirects: bool = False,
        timeout: float = 25) -> tuple[int, bytes]:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise NetError("only HTTPS sources are allowed")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, */*;q=0.5", **(headers or {})}
    for attempt in (1, 2):
        try:
            code, body = _once(url, headers, redirects, timeout)
        except NetError as exc:
            if attempt == 2 or isinstance(exc, SlowError):
                raise
        else:
            if attempt == 2 or code not in (502, 503, 504):
                return code, body
        time.sleep(2)
    raise NetError("could not reach the source")
