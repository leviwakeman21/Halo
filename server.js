// Halo: a self-hosted web proxy with built-in search.
// Zero dependencies. Requires Node 18+.  Run: node server.js
const http = require('http');
const fs = require('fs');
const path = require('path');
const dns = require('dns').promises;
const net = require('net');

const PORT = process.env.PORT || 8080;
const SEARXNG_URL = process.env.SEARXNG_URL || ''; // optional: your own SearXNG instance
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';

/* ---------- safety: never let the proxy reach private networks ---------- */
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v = ip.toLowerCase();
  if (v.startsWith('::ffff:')) return isPrivateIp(v.slice(7));
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80');
}
async function assertPublic(host) {
  const h = host.replace(/^\[|\]$/g, '');
  const ips = net.isIP(h) ? [h] : (await dns.lookup(h, { all: true })).map(r => r.address);
  if (ips.some(isPrivateIp)) throw new Error('private address');
}

/* ---------- URL + HTML rewriting ---------- */
const decode = s => String(s).replace(/&amp;/g, '&').replace(/&quot;/g, '"')
  .replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/&#(x[\da-f]+|\d+);/gi, (_, n) => {
    const cp = n[0].toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : parseInt(n, 10);
    return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
  });
const SKIP_SCHEME = /^\s*(#|data:|blob:|javascript:|about:|mailto:|tel:)/i;

function wrap(u, base) {
  u = decode(u).trim();
  if (!u || SKIP_SCHEME.test(u)) return u;
  try { return '/go?u=' + encodeURIComponent(new URL(u, base).href); } catch { return u; }
}

function rewriteCss(css, base) {
  return css
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, u) => SKIP_SCHEME.test(u) ? m : `url(${q}${wrap(u, base)}${q})`)
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${wrap(u, base)}${q}`);
}

function clientScript(base) {
  const B = JSON.stringify(base).replace(/</g, '\\u003c');
  return `<script>(function(){
var B=${B};
function px(u){u=String(u);if(/^\\s*(#|data:|blob:|javascript:|about:|mailto:|tel:)/i.test(u))return u;
  var a;try{a=new URL(u,B)}catch(e){return u}
  if(a.origin===location.origin){if(a.pathname==='/go')return a.href;a=new URL(a.pathname+a.search+a.hash,B)}
  return '/go?u='+encodeURIComponent(a.href)}
var of=window.fetch;if(of)window.fetch=function(i,o){try{if(typeof i==='string'||i instanceof URL)i=px(i);else if(i&&i.url)i=new Request(px(i.url),i)}catch(e){}return of.call(this,i,o)};
var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(u);return xo.apply(this,arguments)};
window.open=function(u){if(u)location.href=px(u);return null};
var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){if(/^(src|href|poster|data-src)$/i.test(n)&&typeof v==='string')v=px(v);return sa.call(this,n,v)};
[[HTMLImageElement,'src'],[HTMLScriptElement,'src'],[HTMLLinkElement,'href'],[HTMLIFrameElement,'src'],[HTMLSourceElement,'src'],[HTMLAnchorElement,'href'],[HTMLMediaElement,'src']].forEach(function(p){
  var d=Object.getOwnPropertyDescriptor(p[0].prototype,p[1]);if(!d||!d.set)return;
  Object.defineProperty(p[0].prototype,p[1],{get:d.get,set:function(v){d.set.call(this,px(v))},configurable:true})});
document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[target]');if(a)a.target='_self'},true);
document.addEventListener('submit',function(e){var f=e.target;if(!f||f.tagName!=='FORM')return;
  var act=f.getAttribute('action')||B;f.target='_self';
  if((f.getAttribute('method')||'get').toLowerCase()==='get'){e.preventDefault();
    var u=new URL(act,B);u.search=new URLSearchParams(new FormData(f)).toString();location.href=px(u.href)}
  else f.setAttribute('action',px(act))},true);
function tell(){try{parent.postMessage({pxNav:B,title:document.title},'*')}catch(e){}}
tell();addEventListener('DOMContentLoaded',tell);addEventListener('load',tell);
})();</script>`;
}

function rewriteHtml(html, base) {
  html = html
    .replace(/<base\b[^>]*>/gi, '')
    .replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, '')
    .replace(/\s(?:integrity|nonce)\s*=\s*(["']).*?\1/gi, '')
    .replace(/\starget\s*=\s*(["'])_blank\1/gi, ' target="_self"')
    .replace(/(\s(?:href|src|poster|data-src)\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, u) => `${pre}${q}${wrap(u, base)}${q}`)
    .replace(/(\ssrcset\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, v) =>
      `${pre}${q}${v.split(',').map(p => { const [u, ...rest] = p.trim().split(/\s+/); return [wrap(u, base), ...rest].join(' '); }).join(', ')}${q}`)
    .replace(/(<style[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, c) => a + rewriteCss(css, base) + c)
    .replace(/(\sstyle\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, css) => `${pre}${q}${rewriteCss(css, base)}${q}`);
  const tag = clientScript(base);
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + tag) : tag + html;
}

/* ---------- proxy endpoint ---------- */
const DROP = new Set(['content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
  'content-encoding', 'content-length', 'transfer-encoding', 'set-cookie', 'strict-transport-security',
  'connection', 'keep-alive', 'location', 'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'permissions-policy', 'report-to', 'nel', 'alt-svc']);

const send = (res, code, body, type = 'text/plain; charset=utf-8') => { res.writeHead(code, { 'content-type': type }); res.end(body); };
const readBody = req => new Promise((ok, no) => { const c = []; req.on('data', d => c.push(d)); req.on('end', () => ok(Buffer.concat(c))); req.on('error', no); });

async function go(req, res, u) {
  let target;
  try { target = new URL(u); } catch { return send(res, 400, 'Invalid address.'); }
  if (!/^https?:$/.test(target.protocol)) return send(res, 400, 'Only http and https addresses work.');
  try { await assertPublic(target.hostname); } catch (e) { return send(res, 403, 'Blocked: ' + e.message); }

  const headers = {
    'user-agent': UA,
    accept: req.headers.accept || '*/*',
    'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
    referer: target.origin + '/',
  };
  if (req.headers.range) headers.range = req.headers.range;
  let body;
  if (req.method === 'POST') {
    body = await readBody(req);
    headers['content-type'] = req.headers['content-type'] || 'application/x-www-form-urlencoded';
  }

  let r;
  try { r = await fetch(target, { method: req.method === 'POST' ? 'POST' : 'GET', headers, body, redirect: 'manual' }); }
  catch (e) { return send(res, 502, `Could not reach ${target.host} (${(e.cause && e.cause.code) || e.message}).`); }

  const out = { 'access-control-allow-origin': '*' };
  for (const [k, v] of r.headers) if (!DROP.has(k)) out[k] = v;
  const loc = r.headers.get('location');
  if (loc) out.location = wrap(loc, target.href);

  const ct = r.headers.get('content-type') || '';
  const buf = Buffer.from(await r.arrayBuffer());
  let payload = buf;
  if (/text\/html/i.test(ct)) {
    let text;
    try { text = new TextDecoder((/charset=([^;]+)/i.exec(ct) || [, 'utf-8'])[1].trim()).decode(buf); } catch { text = buf.toString('utf8'); }
    payload = Buffer.from(rewriteHtml(text, target.href));
    out['content-type'] = 'text/html; charset=utf-8';
  } else if (/text\/css/i.test(ct)) {
    payload = Buffer.from(rewriteCss(buf.toString('utf8'), target.href));
  }
  res.writeHead(r.status, out);
  res.end(payload);
}

/* ---------- search endpoint (results are rendered inside the app) ---------- */
const strip = s => decode(s.replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();

async function getText(url, opts = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5500);
  try {
    const r = await fetch(url, {
      ...opts, signal: ctl.signal,
      headers: { 'user-agent': UA, 'accept': 'text/html,application/json;q=0.9,*/*;q=0.8',
        'accept-language': 'en-US,en;q=0.9', ...(opts.headers || {}) },
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.text();
  } finally { clearTimeout(timer); }
}

function ddgUrl(href) {
  let url = decode(href);
  const real = /[?&]uddg=([^&]+)/.exec(url);
  if (real) { try { url = decodeURIComponent(real[1]); } catch { return null; } }
  else if (url.startsWith('//')) url = 'https:' + url;
  return /^https?:\/\//.test(url) ? url : null;
}

async function ddgHtml(q) {
  const html = await getText('https://html.duckduckgo.com/html/?q=' + encodeURIComponent(q));
  const out = [];
  const re = /<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>([\s\S]*?)(?=<a[^>]*class="result__a"|$)/g;
  let m;
  while ((m = re.exec(html)) && out.length < 20) {
    const url = ddgUrl(m[1]); if (!url) continue;
    const sn = /class="result__snippet"[^>]*>([\s\S]*?)<\/(?:a|div|td)>/.exec(m[3]);
    out.push({ title: strip(m[2]), url, snippet: sn ? strip(sn[1]) : '' });
  }
  return out;
}

async function ddgLite(q) {
  const html = await getText('https://lite.duckduckgo.com/lite/', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'q=' + encodeURIComponent(q),
  });
  const out = [];
  const parts = html.split(/<a[^>]*class=['"]result-link['"]/).slice(1);
  for (const p of parts) {
    const h = /href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/.exec(p) || /^[^>]*>([\s\S]*?)<\/a>/.exec(p);
    const hrefM = /href="([^"]+)"/.exec(p);
    if (!hrefM) continue;
    const url = ddgUrl(hrefM[1]); if (!url) continue;
    const title = /<\/?[^>]*>([\s\S]*?)<\/a>/.exec(p.slice(p.indexOf('>') + 1));
    const sn = /class=['"]result-snippet['"][^>]*>([\s\S]*?)<\/td>/.exec(p);
    out.push({ title: strip(title ? title[1] : h ? h[2] : url), url, snippet: sn ? strip(sn[1]) : '' });
    if (out.length >= 20) break;
  }
  return out;
}

async function bing(q) {
  const html = await getText('https://www.bing.com/search?setlang=en&q=' + encodeURIComponent(q));
  const out = [];
  for (const block of html.split(/<li class="b_algo"/).slice(1)) {
    const a = /<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/.exec(block);
    if (!a) continue;
    let url = decode(a[1]);
    const enc = /[?&]u=a1([^&]+)/.exec(url);
    if (enc) { try { url = Buffer.from(enc[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'); } catch {} }
    if (!/^https?:\/\//.test(url)) continue;
    const sn = /<p[^>]*>([\s\S]*?)<\/p>/.exec(block);
    out.push({ title: strip(a[2]), url, snippet: sn ? strip(sn[1]) : '' });
    if (out.length >= 20) break;
  }
  return out;
}

async function searxng(q) {
  const j = JSON.parse(await getText(`${SEARXNG_URL.replace(/\/$/, '')}/search?format=json&q=${encodeURIComponent(q)}`));
  return (j.results || []).slice(0, 20).map(x => ({ title: x.title, url: x.url, snippet: x.content || '' }));
}

async function search(q) {
  // Ask every provider at once: one blocked engine no longer delays all the others.
  const providers = [];
  if (SEARXNG_URL) providers.push(['SearXNG', searxng]);
  providers.push(['DuckDuckGo', ddgHtml], ['DuckDuckGo Lite', ddgLite], ['Bing', bing]);

  const attempts = providers.map(async ([name, fn]) => {
    const results = await fn(q);
    if (!Array.isArray(results) || results.length === 0) {
      throw new Error(`${name}: no results`);
    }
    return results.filter(x => x && /^https?:\/\//i.test(x.url || '') && x.title)
      .slice(0, 20);
  });

  // First provider returning usable results wins; all providers have a bounded timeout.
  try {
    const result = await Promise.any(attempts.map(async p => {
      const rows = await p;
      if (!rows.length) throw new Error('No usable results');
      return rows;
    }));
    return result;
  } catch (e) {
    const reasons = (e.errors || []).map(x => x.message).filter(Boolean);
    throw new Error('All search providers failed. ' + reasons.join(' | '));
  }
}

/* ---------- server ---------- */
http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/go') return await go(req, res, url.searchParams.get('u') || '');
    if (url.pathname === '/api/search') {
      const q = (url.searchParams.get('q') || '').trim();
      if (!q) return send(res, 400, '[]', 'application/json');
      try { return send(res, 200, JSON.stringify({ results: await search(q) }), 'application/json'); }
      catch (e) { return send(res, 502, JSON.stringify({ error: e.message }), 'application/json'); }
    }
    if (url.pathname === '/') {
      const publicIndex = path.join(__dirname, 'public', 'index.html');
      const rootIndex = path.join(__dirname, 'index.html');
      const indexPath = fs.existsSync(publicIndex) ? publicIndex : rootIndex;
      if (!fs.existsSync(indexPath)) return send(res, 500, 'Missing index.html');
      return send(res, 200, fs.readFileSync(indexPath), 'text/html; charset=utf-8');
    }
    send(res, 404, 'Not found');
  } catch (e) {
    if (!res.headersSent) send(res, 500, 'Proxy error: ' + e.message); else res.end();
  }
}).listen(PORT, () => console.log(`Halo is running at http://localhost:${PORT}`));
