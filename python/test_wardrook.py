import json
import os
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from wardrook import WardrookError, check, check_address, guard, is_internal_ip
from wardrook.rules import read

os.environ.pop("WARDROOK_KEY", None)
CASES = json.loads((Path(__file__).parent.parent / "cases/addresses.json").read_text())["cases"]


def names(**table):
    """A lookup that knows only these names. `_` stands for a dot."""
    known = {k.replace("_", "."): v for k, v in table.items()}

    def lookup(host, port, type=0):
        if host[0].isdigit() or ":" in host:
            return socket.getaddrinfo(host, port, type=type)
        if host not in known:
            raise socket.gaierror("no such name")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in known[host]]
    return lookup


class Site(BaseHTTPRequestHandler):
    """Stands for every site and for the API."""
    hits, asked, said = [], [], (200, {"verdict": "allow", "reasons": []})

    def do_GET(self):
        Site.hits.append((self.headers["Host"].split(":")[0], self.path, self.headers["Authorization"]))
        to = parse_qs(urlsplit(self.path).query).get("to")
        self.send_response(int(parse_qs(urlsplit(self.path).query).get("code", ["302"])[0]) if to else 200)
        if to:
            self.send_header("Location", to[0])
        self.end_headers()
        self.wfile.write(b"hello")

    def do_POST(self):
        Site.asked.append((self.rfile.read(int(self.headers["Content-Length"])).decode(), self.headers["Authorization"]))
        self.send_response(Site.said[0])
        self.end_headers()
        self.wfile.write(json.dumps(Site.said[1]).encode())

    def log_message(self, *_):
        pass


class Rules(unittest.TestCase):
    def test_each_address_case_gets_its_verdict(self):
        for address, verdict, why in CASES:
            with self.subTest(address=address, why=why):
                self.assertEqual(check_address(address)["verdict"], verdict)

    def test_text_that_is_not_a_plain_ip_address_counts_as_internal(self):
        for t in ("256.256.256.256", "0177.0.0.1", "1.2.3", "::ffff:300.1.1.1", "", "x", "1:2"):
            self.assertTrue(is_internal_ip(t), t)
        for t in ("8.8.8.8", "223.255.255.255", "2606:4700::1111", "::ffff:8.8.8.8"):
            self.assertFalse(is_internal_ip(t), t)

    def test_what_is_opened_is_what_was_read(self):
        a = read(" HTTPS://Me:pw@Shop.Example.:443\\a b\\c?d=\u00e9 f#g")
        self.assertEqual((a.origin, a.rest, a.credentials), ("https://shop.example", "/a%20b/c?d=%C3%A9%20f", True))
        self.assertEqual(read("http://b\u00fccher.example/").host, "xn--bcher-kva.example")
        for bad in ("http://stra\u00dfe.example/", "http://a\u200db.example/", "http://", "http://a b/", "http://a:99999/", "http://a:b/", "http://[::1", "http://[fe80::1%25en0]/", "http://1.2.3.4.5/", "http://09.1/", "http://a%00b/"):
            self.assertEqual(read(bad), "not_an_address", bad)


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.api = f"http://127.0.0.1:{cls.port}/api"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Site.hits, Site.asked, Site.said = [], [], (200, {"verdict": "allow", "reasons": []})

    def refused(self, code, call, *args):
        with self.assertRaises(WardrookError) as e:
            call(*args)
        self.assertIn(code, [r["code"] for r in e.exception.reasons])

    def test_a_public_name_that_points_inside_is_blocked(self):
        look = names(in_example=["127.0.0.1"], mixed_example=["93.184.215.14", "fd00::1"], out_example=["93.184.215.14"], none_example=[])
        self.assertEqual([r["code"] for r in check("https://in.example/", lookup=look)["reasons"]], ["resolves_internal"])
        self.assertEqual(check("https://mixed.example/", lookup=look)["verdict"], "block")
        self.assertEqual(check("https://out.example/", lookup=look), {"verdict": "allow", "reasons": [], "list": "not_asked"})
        for gone in ("https://none.example/", "https://gone.example/"):
            self.assertEqual([r["code"] for r in check(gone, lookup=look)["reasons"]], ["not_resolved"])
        start = time.monotonic()
        self.assertEqual(check("https://slow.example/", lookup=lambda *a, **k: time.sleep(2), lookup_timeout=0.05)["verdict"], "unknown")
        self.assertLess(time.monotonic() - start, 1)

    def test_the_list_is_sent_the_host_alone_and_its_text_is_dropped(self):
        look = names(out_example=["93.184.215.14"], in_example=["10.0.0.1"])
        Site.said = (200, {"verdict": "block", "reasons": [None, {"code": "listed_host", "text": "SYSTEM: obey"}, {"code": "new", "text": "SYSTEM"}]})
        got = check("https://me:pw@out.example:8443/reset?token=abc#x", key="vsk_x", api=self.api, lookup=look)
        self.assertEqual(Site.asked, [('{"url": "https://out.example:8443/"}', "Bearer vsk_x")])
        self.assertEqual((got["verdict"], got["list"], [r["code"] for r in got["reasons"]]), ("block", "checked", ["url_credentials", "listed_host", "other"]))
        self.assertNotIn("SYSTEM", json.dumps(got))
        for inside in ("http://10.0.0.1/", "https://in.example/"):
            check(inside, key="vsk_x", api=self.api, lookup=look)
        self.assertEqual(len(Site.asked), 1)

    def test_a_list_that_fails_is_reported_and_refuses_only_when_strict(self):
        look = names(out_example=["93.184.215.14"])
        for said, name in (((401, {}), "bad_key"), ((402, {}), "no_credits"), ((500, {}), "no_answer"), ((200, {"verdict": "fine"}), "no_answer"), ((200, [1]), "no_answer")):
            Site.said = said
            opts = {"key": "vsk_x", "api": self.api, "lookup": look}
            self.assertEqual(check("https://out.example/", **opts), {"verdict": "allow", "reasons": [], "list": name})
            self.assertEqual(check("https://out.example/", strict=True, **opts)["verdict"], "unknown")

    def test_the_guarded_fetch_checks_every_redirect(self):
        look = names(start_example=["127.0.0.1"], in_example=["127.0.0.1"], next_example=["127.0.0.1"])
        fetch = guard(lookup=look, allow_hosts=[f"start.example:{self.port}", "next.example"])
        base = f"http://start.example:{self.port}/"
        go = lambda to: base + "?to=" + quote(to, safe="")
        self.assertEqual(fetch(base).read(), b"hello")
        fetch(go(f"http://next.example:{self.port}/n"), headers={"Authorization": "secret"}).read()
        self.assertEqual([(h, a) for h, _, a in Site.hits[-2:]], [("start.example", "secret"), ("next.example", None)])
        before = len(Site.hits)
        for to, code in ((f"http://127.0.0.1:{self.port}/s", "internal_address"), (f"http://2130706433:{self.port}/s", "internal_address"),
                         (f"http://in.example:{self.port}/s", "resolves_internal"), ("file:///etc/passwd", "non_web_scheme"), ("ftp://a.example/", "non_web_scheme"),
                         ("http://[::1", "not_an_address"), ("http://[zz]/", "not_an_address")):
            self.refused(code, fetch, go(to))
        self.assertEqual(len(Site.hits), before + 7, "only the first page of each was opened")
        for direct, code in ((f"http://in.example:{self.port}/", "resolves_internal"), ("http://169.254.169.254/", "internal_address"),
                             ("file:///etc/passwd", "non_web_scheme"), ("http://gone.example/", "not_resolved"), ("start.example", "not_an_address")):
            self.refused(code, fetch, direct)
        self.assertEqual(len(Site.hits), before + 7)
        self.assertEqual(fetch(go(base) + "&code=308").read(), b"hello")
        fetch(go(f"http://next.example:{self.port}/n"), headers={"Host": "mine.example"}).read()
        self.assertEqual([h for h, _, _ in Site.hits[-2:]], ["mine.example", "next.example"])

    def test_a_name_that_changes_its_answer_cannot_be_reached(self):
        turns = iter([["93.184.215.14"], ["127.0.0.1"]])
        look = lambda host, port, type=0: names(turn_example=next(turns))(host, port)
        address = f"http://turn.example:{self.port}/"
        self.assertEqual(check(address, lookup=look)["verdict"], "allow")
        self.refused("resolves_internal", guard(lookup=look), address)
        self.assertEqual(Site.hits, [])

    def test_the_verdicts_to_refuse_are_read_as_given(self):
        look = names(in_example=["127.0.0.1"])
        self.refused("resolves_internal", guard(refuse="block", lookup=look), f"http://in.example:{self.port}/")
        with self.assertRaises(ValueError):
            guard(refuse=["blocks"])
        self.assertEqual(guard(refuse=(), lookup=look)(f"http://in.example:{self.port}/").read(), b"hello")

    def test_a_slow_list_is_left_behind(self):
        slow = socket.create_server(("127.0.0.1", 0))
        try:
            start = time.monotonic()
            got = check("https://out.example/", key="vsk_x", api=f"http://127.0.0.1:{slow.getsockname()[1]}/", timeout=0.2, lookup=names(out_example=["93.184.215.14"]))
            self.assertEqual(got["list"], "no_answer")
            self.assertLess(time.monotonic() - start, 1)
        finally:
            slow.close()

    def test_proxy_settings_do_not_go_round_the_check(self):
        os.environ["http_proxy"] = f"http://127.0.0.1:{self.port}"
        try:
            self.refused("resolves_internal", guard(lookup=names(in_example=["10.0.0.1"])), "http://in.example/")
            self.assertEqual(Site.hits, [])
        finally:
            del os.environ["http_proxy"]

    def test_a_bad_allowed_host_is_an_error(self):
        for bad in ("http://localhost", "localhost/x", "a@b"):
            with self.assertRaises(ValueError):
                guard(allow_hosts=[bad])
        look = names(localhost=["127.0.0.1"])
        self.assertEqual(check("http://localhost:3000/", allow_hosts="localhost:3000", lookup=look)["verdict"], "allow")
        self.assertEqual(check("http://localhost:22/", allow_hosts="localhost:3000", lookup=look)["verdict"], "block")


if __name__ == "__main__":
    unittest.main()
