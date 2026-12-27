# Wardrook

Check a link before your AI agent opens it.

A page can tell your agent to open `http://169.254.169.254/`, and on many cloud servers that address hands out the server's own credentials. Wardrook reads the address first and answers `allow`, `warn`, `block` or `unknown`. It runs on your machine and needs no key.

```
npx -y github:wardrook/wardrook check http://2852039166/latest/meta-data/
```

That number is `169.254.169.254` in another spelling, so the verdict is `block`.

## Add it to your agent

The hosted MCP server needs nothing installed, and it also asks Wardrook's block list. In Claude Code, run this line, then type `/mcp` and sign in.

```
claude mcp add --transport http wardrook https://wardrook.com/api/mcp
```

Other clients take the same address, `https://wardrook.com/api/mcp`. You need a free key from [wardrook.com/start](https://wardrook.com/start?utm_source=github&utm_medium=readme) the first time. On a server, or in a client that cannot sign in, send that key as `Authorization: Bearer YOUR_KEY` or `X-API-Key: YOUR_KEY`.

Your agent then has a `check_url` tool. An agent can forget to call a tool, so use the hook below when every link must be checked.

## Check every link in Claude Code

Install the hook with `npm install -g github:wardrook/wardrook`, then add this to `.claude/settings.json`. It checks each address before WebFetch or an MCP tool opens it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "WebFetch|mcp__.*",
        "hooks": [{ "type": "command", "command": "wardrook hook", "timeout": 20, "onFailure": "block" }]
      }
    ]
  }
}
```

A `block` denies the call. `warn` and `unknown` ask you. For `allow` the hook prints nothing, so your own permission rules still decide. It reads the `url`, `uri` and `urls` fields of a tool call, and asks you when it cannot read one. It does not read addresses inside a shell command, and it skips a `uri` that names an MCP resource, such as `docs://guide` or `file:///notes.txt`.

`"onFailure": "block"` makes Claude Code refuse the call when the hook is missing or fails. It needs Claude Code 2.1.295 or later, and an older version goes ahead with the call. To test the hook, run `echo '{"tool_input":{"url":"http://127.0.0.1/"}}' | wardrook hook` and look for `deny`.

## In your code

Run `npm install github:wardrook/wardrook`. For Python, see [`python/`](python/).

`guard()` returns a `fetch` for your agent's tools.

```js
import { guard, WardrookError } from 'wardrook';

const fetch = guard();

try {
  const page = await fetch('https://example.com/');
} catch (e) {
  if (e instanceof WardrookError) console.log(e.verdict, e.reasons);
}
```

It checks every redirect like the first address. It also connects only to an IP address it checked, so a name cannot point somewhere public for the check and somewhere private for the request.

`check(address)` gives the verdict without opening anything. It looks the name up, so a public name that points at a private address is a `block`.

```js
import { check } from 'wardrook';

await check('http://localhost:3000/');
// { verdict: 'block', reasons: [{ code: 'internal_address', text: '...' }], list: 'not_asked' }
```

`check` cannot see where a redirect goes, and the name may change after it answers. Use `guard()` when you make the request yourself.

## Settings

| Option | For the hook | What it does |
| --- | --- | --- |
| `allowHosts: ['localhost:3000']` | `WARDROOK_ALLOW_HOSTS=localhost:3000` | Hosts of yours the agent may open, with commas between them in the hook. Without a port, every port is open. They skip the host rules and the block list |
| `key` | `WARDROOK_KEY` | Also asks Wardrook's block list. Get a key at [wardrook.com](https://wardrook.com/?utm_source=github&utm_medium=readme) |
| `strict: true` | `WARDROOK_STRICT=1` | With a key, no answer from the list counts as `unknown`. Without it, the address rules decide, `list` says `no_answer`, `bad_key` or `no_credits`, and the hook tells you |

With a key, Wardrook receives the scheme, host and port. The path, the query and any password in the address stay on your machine. One check uses one credit, and an address the rules already block uses none. `guard()` asks once for each new connection.

## What it blocks

- Internal, private and reserved addresses, in any spelling the URL parser accepts, and public names that point at one
- Names such as `localhost`, `*.internal` and `*.local`
- Anything that is not `http` or `https`, and the ports that send mail

It warns about an address that carries a user name or a password.

## What it misses

`allow` is not a promise that a page is safe. Wardrook never reads the page, so it cannot see instructions hidden in one. The block list knows some harmful sites and misses many, most of all new ones. `guard()` connects directly and does not use an HTTP proxy.

Keep your agent's permissions small as well.

## The address cases

[`cases/addresses.json`](cases/addresses.json) holds the addresses we test with: octal and hexadecimal spellings, IPv4 inside IPv6, NAT64 and names that only look internal. Run them against any guard. If you find one we get wrong, open an issue.

Wardrook is a Spider product. MIT licence.
