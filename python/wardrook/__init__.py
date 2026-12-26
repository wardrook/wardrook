"""Check a link before your AI agent opens it. https://wardrook.com/docs"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import threading
import urllib.error
import urllib.request
from urllib.parse import urljoin

from .rules import HOST_CODES, RANK, Address, answer, check_address, codes_for, is_internal_ip, read, stronger

__all__ = ["WardrookError", "check", "check_address", "guard", "is_internal_ip"]
__version__ = "0.1.0"

API = "https://wardrook.com/api/url"
# Our sentence for each reason the API adds. The API's own text is never passed on, because a model
# may read it.
LISTED = {
    "listed_host": "This address is listed as harmful.",
    "refused_host": "Wardrook refuses this host.",
    "adult_content": "This host is listed for adult content.",
    "child_safety": "This address breaks our child safety rules.",
    "ip_lookup": "This host shows a caller its own IP address.",
    "cleared_by_you": "You cleared this host.",
}


class WardrookError(Exception):
    """A refused address. `verdict` and `reasons` say why."""

    def __init__(self, result: dict):
        super().__init__(f"Wardrook: {result['verdict']}. " + " ".join(r["text"] for r in result["reasons"]))
        self.verdict = result["verdict"]
        self.reasons = result["reasons"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _allow_list(hosts):
    rows = []
    for entry in (hosts.split(",") if isinstance(hosts, str) else hosts or ()):
        entry = str(entry).strip()
        if not entry:
            continue
        text = f"[{entry}]" if entry.count(":") > 1 and not entry.startswith("[") else entry
        a = None if re.search(r"[/?#@\\\s]", text) else read(f"http://{text}")
        if not isinstance(a, Address):
            raise ValueError(f"allow_hosts takes a host or host:port, not {entry!r}")
        rows.append((a.host, a.port if re.search(r":\d+$", re.sub(r"^\[.*\]", "", text)) else None))
    return lambda a: any(a.host == h and p in (None, a.port) for h, p in rows)


def _in_time(call, timeout: float):
    """What `call` returns, or None when it fails or is late. A late one is left behind, because
    neither a lookup nor a slow answer has a limit on its whole time."""
    box = {}

    def run():
        try:
            box["got"] = call()
        except Exception:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("got")


def _resolve(host: str, port: int, lookup, timeout: float) -> list:
    """Every socket address a name has. Raises OSError when there is none, or none in time."""
    found = _in_time(lambda: lookup(host, port, type=socket.SOCK_STREAM), timeout)
    if not found:
        raise OSError(f"{host} did not resolve")
    return found


def _ask_list(a: Address, key: str, api: str, timeout: float):
    """(verdict, codes) from the block list, or the reason there is none. Only the scheme, the host and the port are sent."""
    try:
        req = urllib.request.Request(api, json.dumps({"url": a.origin + "/"}).encode(), {
            "Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": f"wardrook-python/{__version__}"})
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            said = json.loads(r.read(65536))
        if not isinstance(said, dict) or said.get("verdict") not in ("allow", "warn", "unknown", "block"):
            return "no_answer"
        reasons = said.get("reasons")
        codes = [r["code"] for r in reasons if isinstance(r, dict) and isinstance(r.get("code"), str)] if isinstance(reasons, list) else []
        return said["verdict"], codes
    except urllib.error.HTTPError as e:
        e.close()
        return {401: "bad_key", 402: "no_credits"}.get(e.code, "no_answer")
    except (OSError, ValueError, http.client.HTTPException):
        return "no_answer"


class _Judge:
    def __init__(self, *, key=None, strict=False, allow_hosts=(), refuse=(), lookup=None, lookup_timeout=5.0, timeout=3.0, api=API):
        self.key = os.environ.get("WARDROOK_KEY") if key is None else key
        self.strict, self.api, self.timeout = strict, api, timeout
        self.refuse = (refuse,) if isinstance(refuse, str) else tuple(refuse)
        for v in self.refuse:
            if v not in RANK:
                raise ValueError(f"refuse takes verdicts, not {v!r}")
        self.allowed = _allow_list(allow_hosts)
        self.lookup, self.lookup_timeout = lookup or socket.getaddrinfo, lookup_timeout

    def codes(self, a) -> list:
        codes = codes_for(a)
        return [c for c in codes if c not in HOST_CODES] if isinstance(a, Address) and self.allowed(a) else codes

    def stop(self, result: dict) -> dict:
        if result["verdict"] in self.refuse:
            raise WardrookError(result)
        return result

    def __call__(self, a) -> tuple[dict, list]:
        """The answer, and the socket addresses that were checked."""
        codes = self.codes(a)
        result = self.stop({**answer(codes), "list": "not_asked"})
        if not isinstance(a, Address) or result["verdict"] == "block":
            return result, []
        found, allowed = [], self.allowed(a)
        try:
            found = _resolve(a.host, a.port, self.lookup, self.lookup_timeout)
            if not allowed and not a.ip and any(is_internal_ip(f[4][0]) for f in found):
                codes.append("resolves_internal")
        except OSError:
            if not a.ip and not allowed:
                codes.append("not_resolved")
        if allowed:
            return result, found
        result = self.stop({**answer(codes), "list": "not_asked"})
        return self.stop(self.with_list(a, result)), found

    def with_list(self, a: Address, result: dict) -> dict:
        if not self.key or result["verdict"] == "block":
            return result
        said = _in_time(lambda: _ask_list(a, self.key, self.api, self.timeout), self.timeout) or "no_answer"
        if isinstance(said, str):
            if not self.strict:
                return {**result, "list": said}
            missed = answer(["list_not_checked"])
            return {"verdict": stronger(result["verdict"], missed["verdict"]), "reasons": result["reasons"] + missed["reasons"], "list": said}
        verdict, codes = said
        reasons = list(result["reasons"])
        for c in codes:
            code = c if c in LISTED else "other"
            if not any(r["code"] in (c, code) for r in reasons):
                reasons.append({"code": code, "text": LISTED.get(code, "Wardrook gave a reason this version does not know.")})
        return {"verdict": stronger(result["verdict"], verdict), "reasons": reasons, "list": "checked"}


def check(address: str, **options) -> dict:
    """Check an address without opening it: the address rules, then where its name points, then the
    block list when there is a key.

    options: key (or WARDROOK_KEY), strict (no answer from the list is "unknown"), allow_hosts (hosts of
    yours that skip the host rules and the list), lookup_timeout, timeout.
    Returns {"verdict", "reasons", "list"}. list is not_asked, checked, no_answer, bad_key or no_credits.
    """
    return _Judge(**options)(read(address))[0]


def guard(*, refuse=("block", "unknown"), **options):
    """A fetch for an agent, on urllib. It checks each connection, so a redirect is checked like the
    first address, and it connects to an address it checked, so the name cannot change in between.

    options as for check(). A refusal raises WardrookError. Returns
    fetch(address, data=None, headers=None, method=None, timeout=30), which gives urllib's response.
    """
    judge = _Judge(refuse=refuse, **options)

    class Checked:
        def connect(self):
            scheme = "https" if isinstance(self, http.client.HTTPSConnection) else "http"
            host = f"[{self.host}]" if ":" in self.host else self.host
            _, found = judge(read(f"{scheme}://{host}:{self.port}/"))

            def dial(_address, timeout=None, source_address=None, **_):
                error = OSError(f"{self.host} did not resolve")
                for family, kind, proto, _name, where in found:
                    s = None
                    try:
                        s = socket.socket(family, kind, proto)
                        s.settimeout(timeout if isinstance(timeout, (int, float)) else None)
                        s.connect(where)
                        return s
                    except OSError as e:
                        error = e
                        if s:
                            s.close()
                raise error

            self._create_connection = dial
            super().connect()

    class Plain(Checked, http.client.HTTPConnection):
        pass

    class Secure(Checked, http.client.HTTPSConnection):
        pass

    class PlainHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(Plain, req)

    class SecureHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(Secure, req)

    def readable(address) -> Address:
        a = read(address)
        judge.stop(answer(judge.codes(a)))
        if not isinstance(a, Address):
            raise WardrookError(answer([a]))
        return a

    class Redirect(urllib.request.HTTPRedirectHandler):
        def http_error_302(self, req, fp, code, msg, headers):
            # Before urllib looks at it, so a refusal is always a WardrookError.
            if headers.get("Location"):
                try:
                    readable(urljoin(req.full_url, headers["Location"]))
                except WardrookError:
                    fp.close()
                    raise
                except ValueError:
                    fp.close()
                    raise WardrookError(answer(["not_an_address"])) from None
            return super().http_error_302(req, fp, code, msg, headers)

        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            a = readable(newurl)
            # Python 3.10 does not know 308, which is a 307 that lasts.
            new = super().redirect_request(req, fp, 307 if code == 308 else code, msg, headers, a.origin + a.rest)
            # A new site must not be handed the first one's login.
            if new and a.origin != read(req.full_url).origin:
                for name in ("Authorization", "Cookie", "Proxy-authorization", "Host"):
                    new.remove_header(name)
            return new

    # Built by hand: urllib's default opener also reads files, ftp and the proxy settings.
    opener = urllib.request.OpenerDirector()
    for handler in (PlainHandler, SecureHandler, Redirect, urllib.request.HTTPDefaultErrorHandler,
                    urllib.request.HTTPErrorProcessor, urllib.request.UnknownHandler):
        opener.add_handler(handler())

    def fetch(address: str, data: bytes | None = None, headers: dict | None = None, method: str | None = None, timeout: float = 30):
        a = readable(address)
        return opener.open(urllib.request.Request(a.origin + a.rest, data, headers or {}, method=method), timeout=timeout)

    return fetch
