# Wardrook for Python

Check a link before your AI agent opens it.

A page can tell your agent to open `http://169.254.169.254/`, and on many cloud servers that address hands out the server's own credentials. Wardrook reads the address first and answers `allow`, `warn`, `block` or `unknown`. It runs on your machine, needs no key and has no dependencies.

```
pip install "wardrook @ git+https://github.com/wardrook/wardrook#subdirectory=python"
```

`guard()` returns a fetch for your agent's tools. It is built on `urllib` and returns its response.

```python
from wardrook import WardrookError, guard

fetch = guard()

try:
    page = fetch("https://example.com/").read()
except WardrookError as e:
    print(e.verdict, e.reasons)
```

It checks every redirect like the first address, and it connects only to an IP address it checked, so a name cannot point somewhere public for the check and somewhere private for the request. A login header is dropped when a redirect leaves the site. As with `urllib`, a 4xx or 5xx answer raises `HTTPError` and a failed connection raises `URLError`.

`check(address)` gives the verdict without opening anything.

```python
from wardrook import check

check("http://2852039166/latest/meta-data/")
# {'verdict': 'block', 'reasons': [{'code': 'internal_address', 'text': '...'}], 'list': 'not_asked'}
```

That number is `169.254.169.254` in another spelling. `check` cannot see where a redirect goes, and the name may change after it answers. Another HTTP client may also read an odd address differently. Use `guard()` when you make the request yourself.

## Options

Both functions take these.

| Option | What it does |
| --- | --- |
| `allow_hosts=["localhost:3000"]` | Hosts of yours the agent may open. Without a port, every port is open. They skip the host rules and the block list |
| `key="..."` or `WARDROOK_KEY` | Also asks Wardrook's block list. Get a key at [wardrook.com](https://wardrook.com/?utm_source=github&utm_medium=readme) |
| `strict=True` | With a key, no answer from the list counts as `unknown`. Without it, the address rules decide and `list` says `no_answer`, `bad_key` or `no_credits` |

With a key, Wardrook receives the scheme, host and port. The path, the query and any password in the address stay on your machine. One check uses one credit, and an address the rules already block uses none.

## What it misses

`allow` is not a promise that a page is safe. Wardrook never reads the page, so it cannot see instructions hidden in one. The block list knows some harmful sites and misses many, most of all new ones. `guard()` connects directly and does not use an HTTP proxy.

Wardrook is a Spider product. MIT licence.
