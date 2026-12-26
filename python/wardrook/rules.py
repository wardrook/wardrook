"""The address rules, from the text of an address alone: no lookup, no request.

Python's urlsplit and a browser read odd addresses differently, and that gap is how one gets past a
check. So an address is read here the way the WHATWG URL standard reads it, and `fetch` opens what
was read, never the text it was given. The ranges are the IANA special-purpose address registries,
plus one public address that a cloud uses for its own machines.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import NamedTuple
from urllib.parse import quote, unquote_to_bytes

V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "168.63.129.16/32",  # Azure's address for its agents, reachable from any machine there
)]
# Only 2000::/3 is public. In it, these are for protocol use and for examples.
V6_PUBLIC = ipaddress.ip_network("2000::/3")
V6 = [ipaddress.ip_network(n) for n in ("2001::/23", "2001:db8::/32", "3fff::/20")]
NAT64 = ipaddress.ip_network("64:ff9b::/96")
NAMES = ("localhost", "local", "internal", "intranet", "lan", "home", "corp", "private", "localdomain",
         "home.arpa", "test", "invalid", "onion")
MAIL_PORTS = (25, 465, 587, 2525)
RANK = {"allow": 0, "warn": 1, "unknown": 2, "block": 3}
REASONS = {
    "not_an_address": ("unknown", "This is not an absolute address."),
    "non_web_scheme": ("block", "This address does not use http or https."),
    "internal_address": ("block", "This is an internal, private or reserved address."),
    "resolves_internal": ("block", "This name points at an internal, private or reserved address."),
    "blocked_port": ("block", "This address uses a mail port."),
    "unclear_address": ("unknown", "We cannot tell where this address leads."),
    "not_resolved": ("unknown", "This name did not resolve, so we cannot tell where it leads."),
    "list_not_checked": ("unknown", "The block list did not answer."),
    "url_credentials": ("warn", "This address carries a user name or a password."),
}
HOST_CODES = ("internal_address", "unclear_address")


class Address(NamedTuple):
    """An http or https address as it will be opened. `host` has no brackets and no final dot."""

    scheme: str
    host: str
    ip: bool
    port: int
    rest: str
    credentials: bool

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        usual = {"http": 80, "https": 443}[self.scheme]
        return f"{self.scheme}://{host}" + ("" if self.port == usual else f":{self.port}")


def stronger(a: str, b: str) -> str:
    return b if RANK[b] > RANK[a] else a


def answer(codes: list[str]) -> dict:
    verdict = "allow"
    for c in codes:
        verdict = stronger(verdict, REASONS[c][0])
    return {"verdict": verdict, "reasons": [{"code": c, "text": REASONS[c][1]} for c in codes]}


def is_internal_ip(text: str) -> bool:
    """Whether an IP address is one an agent has no reason to open. Unreadable text is."""
    try:
        ip = ipaddress.ip_address(str(text).split("%")[0])
    except ValueError:
        return True
    if ip.version == 4:
        return any(ip in n for n in V4)
    # These forms write a v4 address in v6, so what counts is the address inside.
    if ip.ipv4_mapped or ip in NAT64:
        return is_internal_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
    if ip.sixtofour:
        return is_internal_ip(str(ip.sixtofour))
    return ip not in V6_PUBLIC or any(ip in n for n in V6)


def _number(text: str) -> int:
    if re.fullmatch(r"0[xX][0-9a-fA-F]*", text):
        return int(text[2:] or "0", 16)
    if re.fullmatch(r"0[0-7]+", text):
        return int(text, 8)
    if re.fullmatch(r"0|[1-9][0-9]*", text):
        return int(text)
    raise ValueError("not a number")


def _v4(host: str) -> str:
    parts = [_number(p) for p in host.split(".")]
    if len(parts) > 4 or any(p > 255 for p in parts[:-1]) or parts[-1] >= 256 ** (5 - len(parts)):
        raise ValueError("not an IPv4 address")
    return str(ipaddress.IPv4Address(sum(p << (8 * (3 - i)) for i, p in enumerate(parts[:-1])) + parts[-1]))


def _host(text: str) -> tuple[str, bool]:
    if text.startswith("["):
        if not text.endswith("]") or "%" in text:
            raise ValueError("bad IPv6 address")
        return str(ipaddress.IPv6Address(text[1:-1])), True
    name = unicodedata.normalize("NFKC", unquote_to_bytes(text).decode("utf-8").replace("\u3002", ".")).lower()
    name = name.replace("\u00ad", "").rstrip(".")
    if re.search("[\u00df\u03c2\u200c\u200d]", name):
        raise ValueError("Python and browsers write this name differently")
    if not name.isascii():
        # The codec turns more kinds of full stop into a dot.
        name = name.encode("idna").decode("ascii").lower().rstrip(".")
    if not name or re.search(r"[\x00-\x20\x7f#%/:<>?@\[\\\]^|]", name):
        raise ValueError("bad host")
    last = name.rsplit(".", 1)[-1]
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last):
        return _v4(name), True
    return name, False


def read(address: str) -> Address | str:
    """The address as it will be opened, or the reason code that says why there is none."""
    text = re.sub(r"[\t\n\r]", "", str(address).strip("".join(map(chr, range(0x21)))))
    m = re.match(r"([A-Za-z][A-Za-z0-9+.\-]*):", text)
    if not m:
        return "not_an_address"
    scheme = m[1].lower()
    if scheme not in ("http", "https"):
        return "non_web_scheme"
    after = re.sub(r"^[/\\]*", "", text[m.end():])
    end = re.search(r"[/\\?#]", after)
    authority, rest = (after[:end.start()], after[end.start():]) if end else (after, "")
    user, at, hostport = authority.rpartition("@")
    pm = re.fullmatch(r"(\[[^\]]*\]|[^:]*)(?::([0-9]*))?", hostport)
    try:
        if not pm:
            raise ValueError("bad host")
        host, ip = _host(pm[1])
        port = int(pm[2]) if pm[2] else {"http": 80, "https": 443}[scheme]
        if port > 65535:
            raise ValueError("bad port")
        rest = rest.split("#")[0]
        path, q, query = rest.partition("?")
        path = quote(path.replace("\\", "/"), safe="/%:@!$&'()*+,;=~-._|[]") or "/"
        rest = path + (q + quote(query, safe="/%:@!$&'()*+,;=~-._?|[]{}\\^`") if q else "")
    except (ValueError, UnicodeError):
        return "not_an_address"
    return Address(scheme, host, ip, port, rest, bool(at and user.strip(":")))


def codes_for(a: Address | str) -> list[str]:
    """The reason codes that hold for an address that `read` returned."""
    if isinstance(a, str):
        return [a]
    codes = []
    if is_internal_ip(a.host) if a.ip else any(a.host == n or a.host.endswith("." + n) for n in NAMES):
        codes.append("internal_address")
    elif not a.ip and "." not in a.host:
        codes.append("unclear_address")
    if a.port in MAIL_PORTS:
        codes.append("blocked_port")
    if a.credentials:
        codes.append("url_credentials")
    return codes


def check_address(address: str) -> dict:
    """{"verdict", "reasons"} from the text of an address alone."""
    return answer(codes_for(read(address)))
