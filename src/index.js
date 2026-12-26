import { lookup as dnsLookup } from 'node:dns';
import { Agent, FormData as UndiciFormData, Request as UndiciRequest, buildConnector, fetch as undiciFetch } from 'undici';
import { answer, codesFor, hostOf, isInternalIp, stronger } from './rules.js';

export { checkAddress, isInternalIp } from './rules.js';

const API = 'https://wardrook.com/api/url';
const VERDICTS = ['allow', 'warn', 'unknown', 'block'];
const HOST_CODES = ['internal_address', 'unclear_address'];
// Our sentence for each reason the API adds. The API's own text is never passed on, because a
// model may read it.
const LISTED = {
  listed_host: 'This address is listed as harmful.',
  refused_host: 'Wardrook refuses this host.',
  adult_content: 'This host is listed for adult content.',
  child_safety: 'This address breaks our child safety rules.',
  ip_lookup: 'This host shows a caller its own IP address.',
  cleared_by_you: 'You cleared this host.',
};

export class WardrookError extends Error {
  constructor(result) {
    super(`Wardrook: ${result.verdict}. ${result.reasons.map((r) => r.text).join(' ')}`.trim());
    this.name = 'WardrookError';
    this.verdict = result.verdict;
    this.reasons = result.reasons;
  }
}

/**
 * A test for the hosts you own and want your agent to reach. Each entry is a host, for every port,
 * or a host and a port: `localhost`, `localhost:3000`, `[::1]:3000`. Throws on anything else.
 */
function allowList(hosts = []) {
  const entries = (typeof hosts === 'string' ? hosts.split(',') : [...hosts]).map((h) => String(h).trim()).filter(Boolean);
  const rows = entries.map((entry) => {
    const text = !entry.startsWith('[') && entry.split(':').length > 2 ? `[${entry}]` : entry;
    const url = /[/?#@\\\s]/.test(text) || !URL.canParse(`http://${text}`) ? null : new URL(`http://${text}`);
    if (!url) throw new TypeError(`allowHosts takes a host or host:port, not "${entry}"`);
    return { host: hostOf(url).host, port: /:(\d+)$/.exec(text.replace(/^\[.*\]/, ''))?.[1] };
  });
  return (url) => {
    const { host } = hostOf(url);
    const port = url.port || (url.protocol === 'https:' ? '443' : '80');
    return rows.some((r) => r.host === host && (!r.port || Number(r.port) === Number(port)));
  };
}

function codesOf(address, allowed) {
  const codes = codesFor(address);
  if (codes.includes('not_an_address') || !allowed(new URL(String(address)))) return codes;
  return codes.filter((c) => !HOST_CODES.includes(c));
}

/** Every address a name has. Rejects when there is none, or none in time. */
function addressesOf(host, { lookup = dnsLookup, lookupTimeout = 5000 }) {
  return new Promise((resolve, reject) => {
    const late = setTimeout(() => reject(new Error(`${host} did not resolve in ${lookupTimeout} ms`)), lookupTimeout);
    lookup(host, { all: true }, (err, found) => {
      clearTimeout(late);
      if (err || !found?.length) reject(err ?? new Error(`${host} has no address`));
      else resolve(found);
    });
  });
}

// What the block list says of a host: { said } or { list }, the reason there is no verdict. The
// path, the query and any password stay here: only the scheme, the host and the port are sent.
async function askList(url, { key, api = API, timeout = 3000, request = undiciFetch }) {
  try {
    const r = await request(api, {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: `${url.origin}/` }),
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
    });
    if (r.status === 401) return { list: 'bad_key' };
    if (r.status === 402) return { list: 'no_credits' };
    const j = await r.json();
    if (!r.ok || !VERDICTS.includes(j?.verdict)) return { list: 'no_answer' };
    const codes = (Array.isArray(j.reasons) ? j.reasons : []).map((x) => x?.code).filter((c) => typeof c === 'string');
    return { said: { verdict: j.verdict, codes } };
  } catch {
    return { list: 'no_answer' };
  }
}

async function withList(url, result, options) {
  const { key = process.env.WARDROOK_KEY, strict = false } = options;
  if (!key || result.verdict === 'block') return { ...result, list: 'not_asked' };
  const { said, list } = await askList(url, { ...options, key });
  if (!said) {
    if (!strict) return { ...result, list };
    const missed = answer(['list_not_checked']);
    return { verdict: stronger(result.verdict, missed.verdict), reasons: [...result.reasons, ...missed.reasons], list };
  }
  const reasons = [...result.reasons];
  for (const c of said.codes) {
    const code = Object.hasOwn(LISTED, c) ? c : 'other';
    // The API sees the same address, so it may repeat a rule that already spoke here.
    if (!reasons.some((r) => r.code === c || r.code === code)) reasons.push({ code, text: LISTED[code] ?? 'Wardrook gave a reason this version does not know.' });
  }
  return { verdict: stronger(result.verdict, said.verdict), reasons, list: 'checked' };
}

// The rules, then where the name points, then the list. `stop` may throw after each step, so a host
// is never sent to the list once it is refused. Returns the answer and the addresses it checked. Without `stop` nothing is opened, so a
// block ends it.
async function judge(address, options, allowed, stop) {
  const codes = codesOf(address, allowed);
  const first = { ...answer(codes), list: 'not_asked' };
  stop?.(first);
  if (codes.includes('not_an_address') || (!stop && first.verdict === 'block')) return { result: first };
  const url = new URL(String(address));
  const { host, ip } = hostOf(url);
  let found = [{ address: host, family: host.includes(':') ? 6 : 4 }];
  let failed;
  if (!ip) {
    try { found = await addressesOf(host, options); } catch (e) { failed = e; }
  }
  if (allowed(url)) return { result: first, found, failed };
  if (failed) codes.push('not_resolved');
  else if (!ip && found.some((a) => isInternalIp(a.address))) codes.push('resolves_internal');
  const second = answer(codes);
  stop?.(second);
  const result = await withList(url, second, options);
  stop?.(result);
  return { result, found, failed };
}

/**
 * Check an address without opening it: the address rules, then where its name points, then the
 * block list when there is a key.
 *
 * options: key (or WARDROOK_KEY), strict (no answer from the list is `unknown`), allowHosts (hosts of
 * yours that skip the host rules and the list), lookup, lookupTimeout, timeout.
 * Returns { verdict, reasons, list }. list is not_asked, checked, no_answer, bad_key or no_credits.
 */
export async function check(address, options = {}) {
  return (await judge(address, options, allowList(options.allowHosts))).result;
}

/**
 * A fetch for an agent. It checks each new connection, so a redirect is checked like the first
 * address, and it connects to an address it checked, so the name cannot change in between.
 *
 * It refuses `block` and `unknown`. options as for check(), and `refuse`, the verdicts to refuse.
 * A refusal throws WardrookError.
 */
export function guard(options = {}) {
  const refuse = [options.refuse ?? ['block', 'unknown']].flat();
  for (const v of refuse) if (!VERDICTS.includes(v)) throw new TypeError(`refuse takes verdicts, not "${v}"`);
  const allowed = allowList(options.allowHosts);
  const stop = (result) => { if (refuse.includes(result.verdict)) throw new WardrookError(result); };

  async function open(to) {
    const name = to.hostname.includes(':') && !to.hostname.startsWith('[') ? `[${to.hostname}]` : to.hostname;
    const { found, failed } = await judge(new URL(`${to.protocol}//${name}${to.port ? `:${to.port}` : ''}/`), options, allowed, stop);
    if (failed) throw failed;
    // Only the addresses that were just checked can be dialled.
    return buildConnector({ lookup: (_host, how, done) => (how?.all ? done(null, found) : done(null, found[0].address, found[0].family)) });
  }
  const dispatcher = new Agent({
    connect(to, done) {
      // The last catch matters: a throw here would otherwise end the process.
      open(to).then((connect) => connect(to, done)).catch((e) => done(e, null));
    },
  });

  return async function guardedFetch(input, init) {
    const native = Boolean(globalThis.Request) && input instanceof globalThis.Request && !(input instanceof UndiciRequest);
    const target = native ? input.url : input instanceof UndiciRequest ? input : String(input);
    // The connection never sees a password in the address, so the first address is read here.
    stop(answer(codesOf(target instanceof UndiciRequest ? target.url : target, allowed)));
    const given = { ...(native && await parts(input)), ...Object.fromEntries(Object.entries(init ?? {}).filter(([, v]) => v !== undefined)) };
    if (given.body !== undefined) given.body = form(given.body);
    try {
      return await undiciFetch(target, { ...given, dispatcher });
    } catch (e) {
      for (let c = e; c; c = c.cause) if (c instanceof WardrookError) throw c;
      throw e;
    }
  };
}

// undici does not know Node's own Request and FormData, so they are turned into its own kind. The body
// is read whole, so that a redirect can send it again.
async function parts(request) {
  const { method, headers, redirect, signal, integrity } = request;
  return { method, headers: [...headers], redirect, signal, integrity, ...(request.body && { body: new Uint8Array(await request.arrayBuffer()) }) };
}

function form(body) {
  if (!globalThis.FormData || !(body instanceof globalThis.FormData) || body instanceof UndiciFormData) return body;
  const out = new UndiciFormData();
  for (const [k, v] of body) out.append(k, v);
  return out;
}
