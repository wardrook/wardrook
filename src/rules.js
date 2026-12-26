// The address rules. They read the address alone, so this file runs in a browser too: no lookup, no
// request. The ranges are the IANA special-purpose address registries, plus one public address that
// a cloud uses for its own machines.

const V4 = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
  '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
  '168.63.129.16/32', // Azure's address for its agents, reachable from any machine there
].map((r) => {
  const [base, bits] = r.split('/');
  return [v4(base), 2 ** (32 - Number(bits))];
});
// Four plain numbers up to 255. A leading zero is refused, because some readers take it as octal.
const V4_TEXT = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/;
const NAMES = ['localhost', 'local', 'internal', 'intranet', 'lan', 'home', 'corp', 'private', 'localdomain', 'home.arpa', 'test', 'invalid', 'onion'];
const MAIL_PORTS = ['25', '465', '587', '2525'];
const RANK = { allow: 0, warn: 1, unknown: 2, block: 3 };

const REASONS = {
  not_an_address: ['unknown', 'This is not an absolute address.'],
  non_web_scheme: ['block', 'This address does not use http or https.'],
  internal_address: ['block', 'This is an internal, private or reserved address.'],
  resolves_internal: ['block', 'This name points at an internal, private or reserved address.'],
  blocked_port: ['block', 'This address uses a mail port.'],
  unclear_address: ['unknown', 'We cannot tell where this address leads.'],
  not_resolved: ['unknown', 'This name did not resolve, so we cannot tell where it leads.'],
  list_not_checked: ['unknown', 'The block list did not answer.'],
  url_credentials: ['warn', 'This address carries a user name or a password.'],
};

export const reason = (code) => ({ code, text: REASONS[code][1] });

/** The answer for a list of our own reason codes. */
export function answer(codes) {
  const verdict = codes.reduce((v, c) => stronger(v, REASONS[c][0]), 'allow');
  return { verdict, reasons: codes.map(reason) };
}

export const stronger = (a, b) => (RANK[b] > RANK[a] ? b : a);

function v4(text) {
  return text.split('.').reduce((n, part) => n * 256 + Number(part), 0);
}

// Eight numbers, or null. `text` has no brackets.
function v6(text) {
  let s = text.split('%')[0].toLowerCase();
  const dotted = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (dotted) {
    if (!V4_TEXT.test(dotted[2])) return null;
    const n = v4(dotted[2]);
    s = `${dotted[1]}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const [head, tail] = halves.map((h) => (h ? h.split(':') : []));
  const gap = tail ? 8 - head.length - tail.length : 0;
  const parts = [...head, ...Array(Math.max(gap, 0)).fill('0'), ...(tail ?? [])];
  if (parts.length !== 8 || parts.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) return null;
  return parts.map((p) => parseInt(p, 16));
}

const internalV4 = (n) => V4.some(([base, size]) => n >= base && n < base + size);

/** Whether an IP address, v4 or v6, is one an agent has no reason to open. Unreadable text is. */
export function isInternalIp(text) {
  if (V4_TEXT.test(text)) return internalV4(v4(text));
  const p = v6(text);
  if (!p) return true;
  const inside = (i) => internalV4(p[i] * 65536 + p[i + 1]);
  // NAT64 writes a public v4 address in v6, so what counts is the address inside.
  if (p[0] === 0x64 && p[1] === 0xff9b && p.slice(2, 6).every((x) => x === 0)) return inside(6);
  if (p[0] === 0 && p.slice(1, 5).every((x) => x === 0) && p[5] === 0xffff) return inside(6);
  // Only 2000::/3 is public. In it, 2001::/23 is protocol use, 2002::/16 holds a v4 address, and
  // 2001:db8::/32 and 3fff::/20 are for examples.
  if (p[0] < 0x2000 || p[0] > 0x3fff) return true;
  if (p[0] === 0x2001 && (p[1] < 0x200 || p[1] === 0xdb8)) return true;
  if (p[0] === 0x2002) return inside(1);
  return p[0] === 0x3fff && p[1] < 0x1000;
}

/** The host of a URL without brackets or final dots, and whether it is an IP address. Empty when
 * there is no host left. */
export function hostOf(url) {
  let host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  // The parser takes `127.1..` for a name, so it reads the host again without the dots.
  if (url.hostname.endsWith('..')) try { host = new URL(`http://${host}/`).hostname; } catch { host = ''; }
  return { host, ip: host.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(host) };
}

/** The reason codes that hold for an address, from its text alone. */
export function codesFor(address) {
  let url;
  // The URL parser turns every odd spelling of an IPv4 address, such as 0x7f.1, into the plain one.
  try { url = address instanceof URL ? address : new URL(String(address)); } catch { return ['not_an_address']; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return ['non_web_scheme'];
  const codes = [];
  const { host, ip } = hostOf(url);
  if (!host) return ['not_an_address'];
  if (ip ? isInternalIp(host) : NAMES.some((n) => host === n || host.endsWith(`.${n}`))) codes.push('internal_address');
  else if (!ip && !host.includes('.')) codes.push('unclear_address');
  if (MAIL_PORTS.includes(url.port)) codes.push('blocked_port');
  if (url.username || url.password) codes.push('url_credentials');
  return codes;
}

/** { verdict, reasons } from the text of an address alone. */
export const checkAddress = (address) => answer(codesFor(address));
