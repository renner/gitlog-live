#!/usr/bin/env node
// Live git log in the browser; click a commit to expand its diff.
// Usage: node gitlog-live.mjs [path/to/repo]
// Env: PORT (8417), HOST (127.0.0.1), INTERVAL (seconds, 30), LIMIT (100),
//      GIT_TIMEOUT (seconds, 30)
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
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

let state = { repo: basename(repo), commits: [], checked: null, error: null };
const clients = new Set();
const send = (res) => { try { res.write(`data: ${JSON.stringify(state)}\n\n`); } catch {} };

async function refresh() {
  let error = null;
  try {
    const out = await git('log', '--all', '--date-order', `-n${LIMIT}`, '-z',
      '--format=%h%x1f%an%x1f%ct%x1f%D%x1f%s');
    state.commits = out.split('\0').filter(Boolean).map((record) => {
      const [hash, author, time, refs, subject] = record.split('\x1f');
      return { hash, author, time: Number(time), subject, refs: refs ? refs.split(', ') : [] };
    });
  } catch (e) {
    error = (e.stderr || e.message).trim();
  }
  state.error = error;
  state.checked = Date.now();
  clients.forEach(send);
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
  body { margin: 0 auto; max-width: 60rem; padding: 1rem;
    background: var(--bg); font: 15px/1.45 system-ui, sans-serif; }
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
<div id="status">Connecting…</div><div id="error"></div>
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
function render() {
  if (!data || !data.commits) return;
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
    meta.append(el('code', c.hash), ' · ' + c.author + ' · ' + ago(c.time));
    li.append(top, clickAction, meta);
    return li;
  }));
  for (const h of [...expanded]) { expanded.delete(h); showPatch(h); }
}
const setLive = (on) => {
  document.body.classList.toggle('live', on);
  $('live').textContent = on ? 'LIVE' : 'OFFLINE';
};
const events = new EventSource('events');
events.onopen = () => setLive(true);
events.onmessage = (event) => {
  setLive(true);
  data = JSON.parse(event.data);
  if (!data.checked) return;
  fresh.clear();
  if (seen) data.commits.forEach((c) => seen.has(c.hash) || fresh.add(c.hash));
  seen = new Set([...(seen ?? []), ...data.commits.map((c) => c.hash)]);
  render();
};
events.onerror = () => { setLive(false); $('status').textContent = 'Connection lost'; };
</script></body></html>`;

try {
  await git('rev-parse', '--git-dir');
} catch (e) {
  const why = e.code === 'ENOENT' ? 'git is not installed' : `${repo} is not a git repository`;
  console.error(`Error: ${why}.\nUsage: node gitlog-live.mjs [path/to/repo]`);
  process.exit(1);
}

setInterval(() => clients.forEach((r) => { try { r.write(': ping\n\n'); } catch {} }), 25_000).unref();

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.url === '/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    clients.add(res);
    res.write(': connected\n\n');
    req.on('close', () => clients.delete(res));
    send(res);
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
