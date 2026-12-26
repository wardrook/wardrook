#!/usr/bin/env node
// wardrook check ADDRESS   prints the answer. Exit 0 for allow and warn, 1 for block and unknown.
// wardrook hook            a Claude Code PreToolUse hook: reads the tool call on stdin.
import { check } from '../src/index.js';

// Below the 20 second timeout in the README, so the hook always gets to answer.
const DEADLINE = 12000;
const options = {
  strict: /^(1|true|yes)$/i.test(process.env.WARDROOK_STRICT ?? ''),
  allowHosts: process.env.WARDROOK_ALLOW_HOSTS ?? '',
};
const LIST = {
  bad_key: 'Wardrook does not know your WARDROOK_KEY, so the block list was not checked.',
  no_credits: 'Your Wardrook plan has no credits left, so the block list was not checked.',
  no_answer: 'The Wardrook block list did not answer. Only the address rules were checked.',
};

// A `uri` such as docs://guide or file:///notes.txt names an MCP resource. A scheme that opens a
// connection does not, and neither does text with a web address or a login in it.
const isResource = (text, scheme) => Boolean(scheme) && !/^(https?|wss?|ftps?|url|view-source)$/.test(scheme) && !/https?:|@/i.test(text) && !/^[^:]*:\d/.test(text);

/** The addresses in a tool call's url, uri and urls fields. Throws on a shape it cannot read. */
function addresses(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('no tool input');
  const all = [];
  for (const field of ['url', 'uri', 'urls']) {
    for (const value of [input[field]].flat()) {
      if (value === undefined || value === null) continue;
      if (typeof value !== 'string') throw new TypeError(`${field} is not text`);
      const text = value.trim();
      const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(text)?.[1].toLowerCase();
      const web = scheme === 'http' || scheme === 'https';
      // `example.com:8080` has a port and no scheme.
      const bare = !scheme || (!web && /^[^:]*:\d/.test(text));
      if (!text || text === 'about:blank' || (field === 'uri' && isResource(text, scheme))) continue;
      // Two addresses in one string. Only the first would be read as a host.
      if (/\s|,\s*[a-z][a-z0-9+.-]*:/i.test(text)) throw new TypeError(`${field} holds more than one address`);
      all.push(bare ? `https://${text}` : text);
    }
  }
  return all;
}

function reply(decision, why, notes = []) {
  const out = {};
  if (decision) out.hookSpecificOutput = { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: `Wardrook: ${why}` };
  if (notes.length) out.systemMessage = notes.join(' ');
  // Nothing is printed for a clear address, so your own permission rules still decide.
  // A lookup may still be running, so the process ends here and not when that does.
  if (!Object.keys(out).length) process.exit(0);
  process.stdout.write(`${JSON.stringify(out)}\n`, () => process.exit(0));
}

async function hook() {
  let text = '';
  for await (const chunk of process.stdin) text += chunk;
  let list;
  try { list = [...new Set(addresses(JSON.parse(text).tool_input))]; } catch { return reply('ask', 'it could not read the address in this tool call, so nothing was checked.'); }
  // The reasons are our own sentences. The address is left out: a stranger may have written it.
  const say = (results, v) => [...new Set(results.filter((r) => r.verdict === v).flatMap((r) => r.reasons.map((x) => x.text)))].join(' ');

  const results = [];
  const work = Promise.all(list.map(async (a) => {
    const r = await check(a, options);
    results.push(r);
    if (r.verdict === 'block') throw r;
  }));
  // The first block answers at once, whatever the other addresses are still waiting for.
  const end = await Promise.race([
    work.then(() => 'done', (e) => (e?.verdict ? 'block' : 'failed')),
    new Promise((r) => { setTimeout(r, DEADLINE, 'late'); }),
  ]);
  const notes = [...new Set(results.map((r) => LIST[r.list]).filter(Boolean))];
  if (end === 'block') return reply('deny', say(results, 'block'), notes);
  if (end === 'failed') return reply('ask', 'the check failed, so nothing was checked. Look at WARDROOK_ALLOW_HOSTS: it takes hosts such as localhost or localhost:3000.');
  if (end === 'late') return reply('ask', 'the check took too long, so it is not complete.', notes);
  for (const v of ['unknown', 'warn']) if (results.some((r) => r.verdict === v)) return reply('ask', say(results, v), notes);
  return reply(null, '', notes);
}

const [command, address] = process.argv.slice(2);
if (command === 'hook') {
  await hook();
} else if (command === 'check' && address) {
  const result = await check(address, options);
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.verdict === 'allow' || result.verdict === 'warn' ? 0 : 1;
} else {
  console.error('Usage: wardrook check ADDRESS\n       wardrook hook   (reads a Claude Code tool call on stdin)');
  process.exitCode = 2;
}
