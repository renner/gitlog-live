#!/usr/bin/env node
// Live git log in the browser; click a commit to expand its diff.
// Usage: node gitlog-live.mjs [path/to/repo]
// Env: PORT (8417), HOST (127.0.0.1), INTERVAL (seconds, 30), LIMIT (100),
//      GIT_TIMEOUT (seconds, 30)
// Signatures are verified with git's settings: gpg.ssh.allowedSignersFile and
// your GPG keyring.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { devNull } from 'node:os';
import { basename, resolve } from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const repo = resolve(process.argv[2] ?? '.');
const PORT = Number(process.env.PORT ?? 8417);
const HOST = process.env.HOST ?? '127.0.0.1';
const INTERVAL = Math.max(5, Number(process.env.INTERVAL) || 30);
const LIMIT = Number(process.env.LIMIT) || 100;
const GIT_TIMEOUT = Number(process.env.GIT_TIMEOUT) || 30; // seconds

const git = async (...args) =>
  (await run('git', ['-C', repo, ...args], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    maxBuffer: 16 * 1024 * 1024,
    timeout: GIT_TIMEOUT * 1000,
  })).stdout;

const clients = new Map(); // response -> selected ref ('' follows HEAD)
const send = (res, data) => { try { res.write(`data: ${JSON.stringify(data)}\n\n`); } catch {} };

// [commit time, lines added, lines removed] for each recent commit on a branch.
// Diffing is the slow part, so results are cached until the branch tip moves.
const activityCache = new Map(); // tip hash -> rows
async function activity(ref) {
  const tip = (await git('rev-parse', '--verify', ref)).trim();
  if (!activityCache.has(tip)) {
    // A few spare days, so the 30-day window is complete in any time zone.
    const out = await git('log', '--since=32.days', '--numstat', '--format=%x01%ct', tip, '--');
    if (activityCache.size >= 20) activityCache.clear();
    activityCache.set(tip, out.split('\x01').slice(1).map((record) => {
      const [time, ...files] = record.split('\n');
      let added = 0, removed = 0;
      for (const [a, r] of files.filter(Boolean).map((f) => f.split('\t'))) {
        added += Number(a) || 0; // binary files show '-'
        removed += Number(r) || 0;
      }
      return [Number(time), added, removed];
    }));
  }
  return activityCache.get(tip);
}

// The kind of signature each commit carries, read from its raw header. git's own
// %G? can't tell: it says "no signature" for SSH ones it is unable to check.
const SIGNATURES = { 'SSH SIGNATURE': 'SSH', 'PGP SIGNATURE': 'GPG',
  'PGP MESSAGE': 'GPG', 'SIGNED MESSAGE': 'X.509' };
async function signatures(tip) {
  const out = await git('log', '--pretty=raw', '--no-abbrev-commit', '--no-decorate',
    '--no-show-signature', '--date-order', `-n${LIMIT}`, tip, '--');
  return new Map(out.split(/^commit /m).slice(1).map((record) => {
    const armor = record.match(/^gpgsig(?:-sha256)? -----BEGIN (.+)-----$/m)?.[1];
    return [record.slice(0, record.indexOf('\n')), armor && (SIGNATURES[armor] ?? 'other')];
  }));
}

// Principals may be a comma-separated list with wildcards; GPG gives "Name <email>".
const signerMatches = (signer, email) => signer.split(',').some((principal) => {
  const pattern = (principal.match(/<(.*)>/)?.[1] ?? principal).trim()
    .replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${pattern}$`, 'i').test(email);
});

// git names only the first identity of a key; these are all of them.
async function identities(fingerprint, signers) {
  if (fingerprint.startsWith('SHA256:')) { // SSH: every signers line with this key
    const print = (key) => 'SHA256:' + createHash('sha256').update(Buffer.from(key, 'base64'))
      .digest('base64').replace(/=+$/, '');
    return signers.split('\n').map((line) => line.trim().split(/\s+/))
      .filter(([first, ...rest]) => !first.startsWith('#') &&
        rest.some((field) => field.startsWith('AAAA') && print(field) === fingerprint))
      .map(([first]) => first.replaceAll('"', ''));
  }
  const gpg = (await git('config', '--get', 'gpg.program').catch(() => '')).trim() || 'gpg';
  const { stdout } = await run(gpg, ['--with-colons', '--list-keys', fingerprint],
    { timeout: GIT_TIMEOUT * 1000 }).catch(() => ({ stdout: '' }));
  return stdout.split('\n').map((line) => line.split(':'))
    .filter((f) => f[0] === 'uid' && f[1] !== 'r').map((f) => f[9]);
}

const checks = new Map(); // hash -> { status, signer, mismatch }
let checksVersion = '';
async function verify(hashes) {
  const file = (await git('config', '--type=path', '--get', 'gpg.ssh.allowedSignersFile')
    .catch(() => '')).trim();
  const signers = file ? await readFile(resolve(repo, file), 'utf8').catch(() => '') : '';
  // Recheck when the signers file changes, and every 5 minutes for keyring changes and expiry.
  const version = [file, signers, Math.floor(Date.now() / 300_000)].join('\0');
  if (version !== checksVersion) { checks.clear(); checksVersion = version; }
  // Without a signers file git checks no SSH signature at all. With an empty one
  // it still tells a good signature from a bad one.
  const config = file ? [] : ['-c', `gpg.ssh.allowedSignersFile=${devNull}`];
  const results = new Map(hashes.filter((h) => checks.has(h)).map((h) => [h, checks.get(h)]));
  const todo = hashes.filter((h) => !results.has(h));
  for (let i = 0; i < todo.length; i += 200) { // keeps the command line short
    const out = await git(...config, 'log', '--no-walk', '--no-show-signature', '-z',
      '--format=%H%x1f%G?%x1f%ce%x1f%GF%x1f%GS', ...todo.slice(i, i + 200), '--');
    for (const record of out.split('\0').filter(Boolean)) {
      const [id, status, email, fingerprint, signer] = record.split('\x1f');
      const mismatch = status === 'G' && !signerMatches(signer, email) &&
        !(await identities(fingerprint, signers)).some((name) => signerMatches(name, email));
      const result = { status, signer, mismatch };
      checks.set(id, result);
      results.set(id, result);
    }
  }
  return results;
}

// Omits `commits` if git fails, so the page keeps showing what it has.
async function snapshot(selected) {
  const data = { repo: basename(repo) };
  try {
    const refs = await git('for-each-ref', '--format=%(refname)%00%(symref)',
      'refs/heads', 'refs/remotes');
    // Symbolic refs such as origin/HEAD only duplicate another branch.
    data.branches = refs.split('\n').map((l) => l.split('\0'))
      .filter(([name, symref]) => name && !symref).map(([name]) => name);
    data.head = (await git('rev-parse', '--abbrev-ref', 'HEAD').catch(() => '')).trim();
    // Only listed refs reach git log, never arbitrary text from the URL.
    if (selected && !data.branches.includes(selected)) {
      data.commits = [];
      data.error = `Branch ${selected} no longer exists`;
    } else if (!selected && !await git('rev-parse', '--verify', '-q', 'HEAD').catch(() => '')) {
      data.commits = []; // no commits yet
      data.activity = [];
    } else {
      // Resolved once, so that all reads below see the same history.
      const tip = (await git('rev-parse', '--verify', selected || 'HEAD')).trim();
      const out = await git('log', '--no-show-signature', '--date-order', `-n${LIMIT}`, '-z',
        '--format=%H%x1f%h%x1f%an%x1f%ct%x1f%D%x1f%s', tip, '--');
      const signed = await signatures(tip);
      // A failed check must not cost us the commit list.
      const verified = await verify([...signed].filter(([, type]) => type).map(([id]) => id))
        .catch(() => new Map());
      data.commits = out.split('\0').filter(Boolean).map((record) => {
        const [id, hash, author, time, refs, subject] = record.split('\x1f');
        return { hash, author, time: Number(time), subject, refs: refs ? refs.split(', ') : [],
          signature: signed.get(id) && { type: signed.get(id), ...verified.get(id) } };
      });
      data.activity = await activity(tip);
    }
  } catch (e) {
    data.error = (e.stderr || e.message).trim();
  }
  data.checked = Date.now();
  return data;
}

async function refresh() {
  for (const selected of new Set(clients.values())) {
    const data = await snapshot(selected);
    for (const [res, ref] of clients) if (ref === selected) send(res, data);
  }
  setTimeout(refresh, INTERVAL * 1000);
}

const validHash = (h) => /^[0-9a-f]{4,40}$/.test(h);

async function getPatchInfo(hash) {
  if (!validHash(hash)) return null;
  try {
    const out = await git('show', '-m', '--first-parent', '--numstat', '--format=', hash);
    let insertions = 0, deletions = 0;
    const files = out.split('\n').filter(Boolean).map((line) => {
      const [added, removed, ...path] = line.split('\t');
      insertions += Number(added) || 0;
      deletions += Number(removed) || 0;
      return { added, removed, path: path.join('\t') };
    });
    return { files, insertions, deletions, total: insertions + deletions };
  } catch { return null; }
}

async function getFullPatch(hash) {
  if (!validHash(hash)) return null;
  try { return await git('show', '-m', '--first-parent', '--format=', hash); }
  catch { return null; }
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>git log</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%237aa2f7' stroke-width='2' stroke-linecap='round'%3E%3Ccircle cx='12' cy='12' r='2.4' fill='%237aa2f7' stroke='none'/%3E%3Cpath d='M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M4.9 4.9a10 10 0 0 0 0 14.2M19.1 4.9a10 10 0 0 1 0 14.2'/%3E%3C/svg%3E">
<style>
  :root { color-scheme: light dark;
    --bg: light-dark(#f6f7f9, #0f1115); --card: light-dark(#fff, #181b22);
    --muted: light-dark(#667, #8b93a3); --accent: light-dark(#2563eb, #7aa2f7); }
  html { font-size: 115%; }
  body { margin: 0 auto; max-width: 60rem; padding: 1rem;
    background: var(--bg); font: .9375rem/1.45 system-ui, sans-serif; }
  h1 { font-size: 1.25rem; margin: 0; }
  .brand { display: flex; align-items: center; gap: .6rem; }
  .logo { width: 1.9rem; height: 1.9rem; color: var(--accent); fill: none; stroke: currentColor;
    stroke-width: 1.8; stroke-linecap: round; flex: none; }
  #live { margin-left: auto; display: flex; align-items: center; gap: .4rem;
    font: .72rem ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    letter-spacing: .12em; color: var(--muted); }
  #live::before { content: ''; width: .5rem; height: .5rem; border-radius: 50%; background: currentColor; }
  body.live #live { color: #3fb950; }
  body.live #live::before { animation: pulse 1.6s ease-out infinite; }
  body.live .arc1 { animation: wave 1.6s ease-in-out infinite; }
  body.live .arc2 { animation: wave 1.6s ease-in-out .3s infinite; }
  body:not(.live) .arc1, body:not(.live) .arc2 { opacity: .25; }
  @keyframes pulse { 0% { box-shadow: 0 0 0 0 color-mix(in srgb, #3fb950 60%, transparent); }
    100% { box-shadow: 0 0 0 .5rem transparent; } }
  @keyframes wave { 0%, 100% { opacity: .25; } 50% { opacity: 1; } }
  @media (prefers-reduced-motion: reduce) { body.live * , body.live #live::before { animation: none !important; } }
  #status, .meta { color: var(--muted); font-size: .85rem; }
  .picker { display: block; margin: .6rem 0 .3rem; font-size: .85rem; color: var(--muted); }
  .picker select { font: inherit; max-width: 100%; margin-left: .3rem; }
  #stats { display: flex; flex-wrap: wrap; gap: .4rem; margin-top: .6rem; }
  #stats[hidden] { display: none; }
  .stat { background: var(--card); border-radius: 8px; padding: .4rem .8rem; }
  .stat span { display: block; color: var(--muted); font-size: .75rem; }
  .stat b { font-size: 1.25rem; font-weight: 600; white-space: nowrap; }
  .spark { flex: 1; min-width: 14rem; }
  .spark svg { display: block; width: 100%; height: 2rem; }
  .spark .bar { fill: var(--accent); }
  .spark .base { fill: var(--muted); opacity: .35; }
  .spark .hit { fill: transparent; }
  .spark g:hover .hit { fill: var(--muted); opacity: .2; }
  #error { color: #e5534b; white-space: pre-wrap; }
  ul { list-style: none; padding: 0; }
  li { background: var(--card); border-radius: 8px; padding: .6rem .8rem;
    margin-bottom: .4rem; border-left: 3px solid transparent;
    overflow-wrap: anywhere; cursor: pointer; }
  li:hover { border-left-color: var(--accent); }
  li.new { border-left-color: var(--accent); animation: flash 3s ease-out; }
  @keyframes flash { from { background: color-mix(in srgb, var(--accent) 35%, var(--card)); } }
  .ref { display: inline-block; margin-right: .35rem; padding: 0 .45rem;
    border: 1px solid var(--accent); border-radius: 99px;
    color: var(--accent); font-size: .75rem; }
  code { color: var(--accent); }
  .sig { padding: 0 .35rem; border: 1px solid; border-radius: 4px; font-size: .75rem;
  }
  .sig.good { color: light-dark(#1a7f37, #3fb950); }
  .sig.warn { color: light-dark(#9a6700, #d29922); }
  .sig.bad { color: light-dark(#cf222e, #f85149); font-weight: 600; }
  .sig.none { border-style: dashed; opacity: .7; }
  .expand { font: .8rem ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    color: var(--muted); letter-spacing: .04em; user-select: none; }
  .expand::before { content: '▸_ '; color: var(--accent); }
  li.expanded .expand::before { content: '▾_ '; }
  li:hover .expand { color: var(--accent); }
  .patch { margin-top: .5rem; background: var(--bg); border-radius: 6px; overflow: hidden; }
  .patch-header { display: flex; justify-content: space-between; align-items: center;
    padding: .4rem .6rem; background: #181b22; color: var(--muted); font-size: .8rem;
    border-bottom: 1px solid #333; }
  .patch-title { font-weight: 600; }
  .patch-controls { display: flex; gap: .4rem; align-items: center; }
  .patch-controls button { background: transparent; border: 1px solid var(--muted);
    color: var(--muted); border-radius: 4px; padding: .15rem .4rem; cursor: pointer; font: inherit; }
  .patch-controls button:hover { color: var(--accent); border-color: var(--accent); }
  .patch-content { background: var(--bg); padding: .5rem; overflow: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .78rem;
    max-height: 400px; }
  .patch-content.fullscreen { max-height: none; position: fixed; top: 0; left: 0;
    right: 0; bottom: 0; z-index: 1000; }
  .fs-close { position: sticky; top: 0; float: right; z-index: 1; cursor: pointer;
    background: var(--card); color: var(--accent); border: 1px solid var(--accent);
    border-radius: 4px; padding: .2rem .5rem; font: inherit; }
  .diff-line { display: block; padding: 0 .3rem; }
  .diff-add { color: #4caf50; }
  .diff-remove { color: #f44336; }
  .diff-context { color: var(--muted); }
  .patch-file-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: .25rem; padding: .5rem; max-height: 300px; overflow: auto; }
  .patch-file-item { display: flex; justify-content: space-between; align-items: center;
    padding: .25rem .4rem; background: #181b22; border-radius: 4px; cursor: pointer; }
  .patch-file-item:hover { background: #2a2e3a; }
  .patch-file-item .mode { font-size: .7em; opacity: .7; }
  .patch-msg { padding: .5rem; color: var(--muted); font-size: .85rem; }
  .patch-msg a { color: var(--accent); }
</style></head><body>
<div class="brand"><svg class="logo" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="2.4" fill="currentColor" stroke="none"/><path class="arc1" d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4"/><path class="arc2" d="M4.9 4.9a10 10 0 0 0 0 14.2M19.1 4.9a10 10 0 0 1 0 14.2"/></svg>
<h1 id="title">git log</h1><span id="live" title="Receiving live updates">OFFLINE</span></div>
<label class="picker">Branch <select id="branch"></select></label>
<div id="status">Connecting…</div><div id="error"></div>
<div id="stats" hidden>
  <div class="stat"><span>Commits today</span><b id="today"></b></div>
  <div class="stat"><span>Commits, 7 days</span><b id="week"></b></div>
  <div class="stat"><span>Lines, 7 days</span><b id="lines"></b></div>
  <div class="stat spark"><span>Commits per day, 30 days</span><svg id="spark" viewBox="0 0 300 32" preserveAspectRatio="none" role="img"></svg></div>
</div>
<ul id="log"></ul>
<script>
let data, seen, expanded = new Set();
const fresh = new Set();
const MAX_INLINE_LINES = 50000;
const GIT_TIMEOUT = ${GIT_TIMEOUT};
function waiting(node, label) {
  const t0 = Date.now();
  const tick = () => {
    node.textContent = '⏳ ' + label + ' ' + Math.floor((Date.now() - t0) / 1000) + 's / ' + GIT_TIMEOUT + 's';
  };
  tick();
  const timer = setInterval(tick, 500);
  return () => clearInterval(timer);
}
const check = (r) => { if (!r.ok) throw new Error('HTTP ' + r.status); return r; };
const FAIL = 'Failed to load (git error or timed out after ' + GIT_TIMEOUT + 's)';
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  node.textContent = text ?? '';
  if (cls) node.className = cls;
  return node;
};
const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
function ago(seconds) {
  let diff = seconds - Date.now() / 1000;
  for (const [unit, size] of [['second', 60], ['minute', 60], ['hour', 24], ['day', 30], ['month', 12]]) {
    if (Math.abs(diff) < size) return rtf.format(Math.round(diff), unit);
    diff /= size;
  }
  return rtf.format(Math.round(diff), 'year');
}
function showPatch(hash) {
  const li = document.querySelector('li[data-hash="' + hash + '"]');
  if (!li) return;
  const patchEl = li.querySelector('.patch');
  if (patchEl) {
    li.classList.remove('expanded');
    patchEl.remove();
    expanded.delete(hash);
    return;
  }
  li.classList.add('expanded');
  expanded.add(hash);
  const header = el('div', '', 'patch-header');
  header.innerHTML = '<span class="patch-title">' + hash + '</span>';
  const controls = el('div', '', 'patch-controls');
  const btn1 = el('button', 'Full patch');
  btn1.onclick = () => showFullPatch(hash);
  controls.append(btn1);
  header.append(controls);
  const content = el('div', '', 'patch-content');
  const msg = el('div', '', 'patch-msg');
  const stop = waiting(msg, 'Waiting for git…');
  const patchWrap = el('div', '', 'patch');
  patchWrap.append(header, msg, content);
  li.append(patchWrap);
  fetch('/patch/' + hash)
    .then(check).then(r => r.json())
    .then(info => { stop(); renderPatchInfo(info, hash, msg, content); })
    .catch(() => { stop(); msg.textContent = FAIL; });
}
function renderPatchInfo(info, hash, msgEl, contentEl) {
  if (!info || !info.files || info.files.length === 0) {
    msgEl.textContent = 'No files changed or failed to read patch';
    return;
  }
  msgEl.remove();
  const total = info.insertions + info.deletions;
  if (total > MAX_INLINE_LINES) {
    const note = el('div', 'Large patch (' + total + ' changed lines). Showing file list.', 'patch-msg');
    const btn = el('button', 'Load full diff');
    btn.onclick = () => loadDiff(hash, contentEl);
    note.append(document.createElement('br'), btn);
    contentEl.replaceChildren(note);
    const fileList = el('div', '', 'patch-file-list');
    info.files.forEach(f => {
      const item = el('div', '', 'patch-file-item');
      item.innerHTML = '<span>' + escapeHtml(f.path) + '</span>';
      if (f.added || f.removed) {
        item.innerHTML += '<span class="mode">' + (f.added || 0) + '+' + (f.removed || 0) + '-</span>';
      }
      fileList.append(item);
    });
    contentEl.append(fileList);
  } else {
    loadDiff(hash, contentEl);
  }
}
function loadDiff(hash, contentEl) {
  const wait = el('div', '', 'patch-msg');
  contentEl.replaceChildren(wait);
  const stop = waiting(wait, 'Loading diff…');
  fetch('/patch/full/' + hash)
    .then(check).then(r => r.text())
    .then(patch => { stop(); renderFullPatch(patch, contentEl); })
    .catch(() => { stop(); wait.textContent = FAIL; });
}
function renderFullPatch(patch, contentEl) {
  contentEl.replaceChildren();
  const pre = el('pre');
  const lines = patch.split('\\n');
  let addedCount = 0, removedCount = 0;
  lines.forEach(line => {
    const span = el('span', line, 'diff-line');
    if (line.startsWith('+')) { span.classList.add('diff-add'); addedCount++; }
    else if (line.startsWith('-')) { span.classList.add('diff-remove'); removedCount++; }
    else { span.classList.add('diff-context'); }
    pre.append(span);
  });
  const summary = el('div', '', 'patch-msg');
  summary.textContent = addedCount + ' additions, ' + removedCount + ' deletions';
  contentEl.append(summary, pre);
}
function showFullPatch(hash) {
  const li = document.querySelector('li[data-hash="' + hash + '"]');
  if (!li) return;
  const patchEl = li.querySelector('.patch');
  if (!patchEl) return;
  const content = patchEl.querySelector('.patch-content');
  if (!content) return;
  setFullscreen(content, !content.classList.contains('fullscreen'));
}
function setFullscreen(content, on) {
  content.classList.toggle('fullscreen', on);
  content.querySelector(':scope > .fs-close')?.remove();
  if (on) {
    const close = el('button', '✕ Close (Esc)', 'fs-close');
    close.onclick = () => setFullscreen(content, false);
    content.prepend(close);
  }
}
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  document.querySelectorAll('.patch-content.fullscreen').forEach((c) => setFullscreen(c, false));
});
function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
const short = (ref) => ref.replace('refs/heads/', '').replace('refs/remotes/', '');
function renderPicker() {
  const head = data.head === 'HEAD' ? 'detached HEAD' : data.head;
  const options = [new Option('Checked out' + (head ? ' (' + head + ')' : ''), '')];
  for (const ref of data.branches ?? []) options.push(new Option(short(ref), ref));
  if (selected && !data.branches?.includes(selected)) options.push(new Option(short(selected), selected));
  // Rebuild only on change, so a refresh does not close an open dropdown.
  const key = JSON.stringify(options.map((o) => [o.text, o.value]));
  if ($('branch').dataset.key !== key) {
    $('branch').replaceChildren(...options);
    $('branch').dataset.key = key;
  }
  $('branch').value = selected;
}
const svg = (tag, attrs) => {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  return node;
};
const DAYS = 30;
// Calendar days in the browser's time zone; index DAYS - 1 is today.
const dayNumber = (d) => Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / 864e5);
function renderStats() {
  $('stats').hidden = !data.activity;
  if (!data.activity) return;
  const today = dayNumber(new Date());
  const counts = Array(DAYS).fill(0);
  let week = 0, added = 0, removed = 0;
  for (const [time, a, r] of data.activity) {
    // Clock skew can date a commit in the future: count it as today.
    const age = Math.max(0, today - dayNumber(new Date(time * 1000)));
    if (age < DAYS) counts[DAYS - 1 - age]++;
    if (age < 7) { week++; added += a; removed += r; }
  }
  $('today').textContent = counts[DAYS - 1];
  $('week').textContent = week;
  $('lines').textContent = '+' + added.toLocaleString('en') + ' −' + removed.toLocaleString('en');
  const max = Math.max(1, ...counts);
  $('spark').setAttribute('aria-label', 'Commits per day over 30 days, busiest day: ' + Math.max(...counts));
  $('spark').replaceChildren(...counts.map((n, i) => {
    const date = new Date();
    date.setDate(date.getDate() - (DAYS - 1 - i));
    const g = svg('g', {});
    const title = svg('title', {});
    title.textContent = date.toLocaleDateString('en', { month: 'short', day: 'numeric' }) +
      ': ' + n + (n === 1 ? ' commit' : ' commits');
    const x = i * 10 + 1, h = n ? Math.max(3, n / max * 31) : 0;
    g.append(title, svg('rect', { class: 'hit', x: i * 10, y: 0, width: 10, height: 32 }),
      svg('rect', { class: 'base', x, y: 31, width: 8, height: 1 }),
      svg('rect', { class: 'bar', x, y: 32 - h, width: 8, height: h, rx: 2 }));
    return g;
  }));
}
// Returns [label, class, tooltip]; the status letters are those of git's %G?.
function describeSignature(s) {
  if (!s) return ['unsigned', 'none', 'No signature'];
  const { type, status, signer, mismatch } = s;
  if (status === 'G') {
    return mismatch
      ? ['⚠ ' + type + ' verified, signer ' + signer, 'warn', 'The signer is not the committer']
      : ['✓ ' + type + ' verified, ' + signer, 'good', 'Valid signature from a trusted key'];
  }
  if (status === 'B') return ['✗ bad ' + type + ' signature', 'bad', 'The signature does not match the commit'];
  if (status === 'U') {
    return [type + ' signed, key not trusted', '', 'Valid signature, but nothing says whose key it is'];
  }
  const problem = { X: 'signature expired', Y: 'key expired', R: 'key revoked' }[status];
  if (problem) return ['⚠ ' + type + ' ' + problem, 'warn', 'Signed by ' + signer];
  return [type + " signed, can't check", '', 'Missing public key or verification tool'];
}
function render() {
  if (!data) return;
  renderStats();
  renderPicker();
  document.title = data.repo + ' · git log';
  $('title').textContent = data.repo;
  $('status').textContent = data.checked
    ? 'Updated ' + new Date(data.checked).toLocaleTimeString() : 'Loading…';
  $('error').textContent = data.error || '';
  $('log').replaceChildren(...data.commits.map((c) => {
    const li = el('li', '', fresh.has(c.hash) ? 'new' : '');
    li.dataset.hash = c.hash;
    const top = el('div');
    const clickAction = el('div', 'diff', 'expand');
    li.onclick = (e) => { if (!e.target.closest('.patch')) showPatch(c.hash); };
    top.append(...c.refs.map((r) => el('span', r, 'ref')), el('span', c.subject));
    const meta = el('div', '', 'meta');
    const [label, cls, title] = describeSignature(c.signature);
    const sig = el('span', label, 'sig ' + cls);
    sig.title = title;
    meta.append(el('code', c.hash), ' · ' + c.author + ' · ' + ago(c.time) + ' · ', sig);
    li.append(top, clickAction, meta);
    return li;
  }));
  for (const h of [...expanded]) { expanded.delete(h); showPatch(h); }
}
const setLive = (on) => {
  document.body.classList.toggle('live', on);
  $('live').textContent = on ? 'LIVE' : 'OFFLINE';
};
let selected = new URLSearchParams(location.search).get('branch') ?? '';
let events;
function connect() {
  events?.close();
  data = seen = undefined;
  expanded.clear();
  fresh.clear();
  $('log').replaceChildren();
  $('stats').hidden = true;
  $('error').textContent = '';
  $('status').textContent = 'Loading…';
  events = new EventSource('events?branch=' + encodeURIComponent(selected));
  events.onopen = () => setLive(true);
  events.onmessage = (event) => {
    setLive(true);
    const next = JSON.parse(event.data);
    const commits = next.commits ?? data?.commits ?? [];
    // A checkout changes the whole list: don't flash it all as new.
    if (!selected && data && next.head !== data.head) seen = undefined;
    fresh.clear();
    if (seen) commits.forEach((c) => seen.has(c.hash) || fresh.add(c.hash));
    if (next.commits) seen = new Set([...(seen ?? []), ...commits.map((c) => c.hash)]);
    data = { ...next, commits, branches: next.branches ?? data?.branches,
      activity: next.activity ?? data?.activity };
    render();
  };
  events.onerror = () => { setLive(false); $('status').textContent = 'Connection lost'; };
}
$('branch').onchange = () => {
  selected = $('branch').value;
  history.replaceState(null, '', selected ? '?branch=' + encodeURIComponent(selected) : location.pathname);
  connect();
};
connect();
</script></body></html>`;

try {
  await git('rev-parse', '--git-dir');
} catch (e) {
  const why = e.code === 'ENOENT' ? 'git is not installed' : `${repo} is not a git repository`;
  console.error(`Error: ${why}.\nUsage: node gitlog-live.mjs [path/to/repo]`);
  process.exit(1);
}

setInterval(() => clients.forEach((_, r) => { try { r.write(': ping\n\n'); } catch {} }), 25_000).unref();

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    const selected = url.searchParams.get('branch') ?? '';
    clients.set(res, selected);
    res.write(': connected\n\n');
    req.on('close', () => clients.delete(res));
    send(res, await snapshot(selected));
    return;
  }
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(page);
    return;
  }
  if (url.pathname.startsWith('/patch/full/')) {
    const hash = url.pathname.split('/')[3];
    if (!hash) { res.writeHead(400).end(); return; }
    const patch = await getFullPatch(hash);
    res.writeHead(patch ? 200 : 404, { 'Content-Type': 'text/plain' });
    res.end(patch || '');
    return;
  }
  if (url.pathname.startsWith('/patch/')) {
    const hash = url.pathname.split('/')[2];
    if (!hash) { res.writeHead(400).end(); return; }
    const info = await getPatchInfo(hash);
    res.writeHead(info ? 200 : 404, { 'Content-Type': 'application/json' });
    res.end(info ? JSON.stringify(info) : '{}');
    return;
  }
  res.writeHead(404).end();
}).listen(PORT, HOST, () => {
  console.log(`Serving ${repo} on http://${HOST}:${PORT}`);
  refresh();
});
