// Halo: a self-hosted web proxy with built-in search.
// Zero dependencies. Requires Node 18+.  Run: node server.js
//
// Settings (environment variables):
//   PASSWORD      required to listen beyond this computer (any username)
//   HOST          default: 127.0.0.1 without PASSWORD, 0.0.0.0 with it
//   PORT          the app, default 8080
//   PROXY_PORT    proxied pages, default PORT+1 (a separate origin from the app)
//   PROXY_ORIGIN  e.g. https://p.example.com, if a reverse proxy serves proxied pages there
//                 (it must pass the Host header through; both names can point at PORT)
//   SINGLE_ORIGIN 1 = serve everything on one port (for hosts like Render). Weaker: scripts on
//                 proxied sites can then reach the app and use your login.
//   SEARXNG_URL   optional: your own SearXNG instance, tried first
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const dns = require('dns');
const net = require('net');
const zlib = require('zlib');
const crypto = require('crypto');
const { pipeline } = require('stream');

const PORT = Number(process.env.PORT) || 8080;
const PROXY_PORT = Number(process.env.PROXY_PORT) || PORT + 1;
const PROXY_ORIGIN = (process.env.PROXY_ORIGIN || '').replace(/\/$/, '');
const SINGLE_ORIGIN = process.env.SINGLE_ORIGIN === '1';
const PASSWORD = process.env.PASSWORD || '';
const HOST = process.env.HOST || (PASSWORD ? '0.0.0.0' : '127.0.0.1');
const SEARXNG_URL = process.env.SEARXNG_URL || '';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';
const MAX_POST = 10 * 1024 * 1024;   // request body limit
const MAX_REWRITE = 8 * 1024 * 1024; // largest HTML/CSS page we rewrite
const IDLE_MS = 20000;               // upstream silence before giving up

/* ---------- safety: never let the proxy reach private networks ---------- */
const blocked = new net.BlockList(); // IPv4 rules also cover ::ffff: mapped addresses
for (const [ip, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]]) blocked.addSubnet(ip, bits, 'ipv4');
for (const [ip, bits] of [['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['2002::', 16], ['fc00::', 7], ['fe80::', 10],
  ['fec0::', 10], ['ff00::', 8]]) blocked.addSubnet(ip, bits, 'ipv6');
const isPrivateIp = ip => blocked.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');

// Used as the socket's own DNS lookup, so the address we check is the address we connect to.
function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some(a => isPrivateIp(a.address))) return cb(Object.assign(new Error('private address'), { code: 'EPRIVATE' }));
    if (opts.all) cb(null, list); else cb(null, list[0].address, list[0].family);
  });
}

/* ---------- login sessions + per-visitor cookies ---------- */
const sessions = new Map(); // sid -> { jar: Map }
const tickets = new Map();  // one-time handoff to a PROXY_ORIGIN on another hostname
const fails = new Map();    // ip -> { n, until }
const same = (a, b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest());

function newSession(res) {
  const sid = crypto.randomBytes(24).toString('hex');
  const session = { sid, jar: new Map() };
  sessions.set(sid, session);
  if (sessions.size > 500) sessions.delete(sessions.keys().next().value);
  setSid(res, sid);
  return session;
}
const setSid = (res, sid) => res.setHeader('set-cookie', `halo_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`);

// Returns the visitor's session, or null after sending a 401/429.
function authorize(req, res) {
  const found = sessions.get((/(?:^|;\s*)halo_sid=([a-f0-9]+)/.exec(req.headers.cookie || '') || [])[1]);
  if (found) return found;
  if (!PASSWORD) return newSession(res);
  const ip = req.socket.remoteAddress;
  const f = fails.get(ip);
  if (f && f.n >= 10 && Date.now() < f.until) { send(res, 429, 'Too many attempts. Wait a few minutes.'); return null; }
  const m = /^Basic (.+)$/i.exec(req.headers.authorization || '');
  if (m) {
    const pair = Buffer.from(m[1], 'base64').toString();
    if (same(pair.slice(pair.indexOf(':') + 1), PASSWORD)) { fails.delete(ip); return newSession(res); }
    fails.set(ip, { n: (f && Date.now() < f.until ? f.n : 0) + 1, until: Date.now() + 300000 });
    if (fails.size > 5000) fails.delete(fails.keys().next().value);
  }
  res.setHeader('www-authenticate', 'Basic realm="Halo", charset="UTF-8"');
  send(res, 401, 'Password required.');
  return null;
}

function storeCookies(jar, url, lines) {
  for (const line of lines || []) {
    const [pair, ...attrs] = line.split(';');
    const eq = pair.indexOf('=');
    if (eq < 1) continue;
    const c = { name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1).trim(), domain: url.hostname, hostOnly: true,
      path: url.pathname.slice(0, url.pathname.lastIndexOf('/')) || '/', secure: false, expires: Infinity };
    let maxAge;
    for (const a of attrs) {
      const [k, ...r] = a.split('=');
      const key = k.trim().toLowerCase(), v = r.join('=').trim();
      if (key === 'domain' && v) {
        const d = v.replace(/^\./, '').toLowerCase();
        // rough public-suffix guard: rejects "com" and "co.uk"-style domains
        if (d !== url.hostname && (net.isIP(url.hostname) || !url.hostname.endsWith('.' + d) || !d.includes('.') || /^(co|com|net|org|gov|ac|edu)\.[a-z]{2}$/.test(d))) { c.name = ''; break; }
        c.domain = d; c.hostOnly = false;
      } else if (key === 'path' && v.startsWith('/')) c.path = v;
      else if (key === 'secure') c.secure = true;
      else if (key === 'max-age' && /^-?\d+$/.test(v)) maxAge = Date.now() + Number(v) * 1000;
      else if (key === 'expires' && !Number.isNaN(Date.parse(v))) c.expires = Date.parse(v);
    }
    if (!c.name || line.length > 4096) continue;
    if (maxAge !== undefined) c.expires = maxAge;
    const id = [c.domain, c.path, c.name].join('\n');
    jar.delete(id);
    if (c.expires > Date.now()) jar.set(id, c);
    if (jar.size > 300) jar.delete(jar.keys().next().value);
  }
}

function cookieHeader(jar, url) {
  const h = url.hostname, p = url.pathname;
  return [...jar.values()].filter(c => c.expires > Date.now() &&
    (c.hostOnly ? h === c.domain : h === c.domain || h.endsWith('.' + c.domain)) &&
    (p === c.path || p.startsWith(c.path.endsWith('/') ? c.path : c.path + '/')) &&
    (!c.secure || url.protocol === 'https:'))
    .sort((a, b) => b.path.length - a.path.length).map(c => `${c.name}=${c.value}`).join('; ');
}

/* ---------- URL + HTML rewriting ---------- */
const decode = s => String(s).replace(/&amp;/g, '&').replace(/&quot;/g, '"')
  .replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/&#(x[\da-f]+|\d+);/gi, (_, n) => {
    const cp = n[0].toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : parseInt(n, 10);
    return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
  });
const SKIP_SCHEME = /^\s*(#|data:|blob:|javascript:|about:|mailto:|tel:)/i;

const escAttr = s => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const WRAPPED = /^\/go\?u=https?%3A/i;

// Takes an already-decoded URL; callers escape for HTML where needed.
function wrap(u, base) {
  u = u.trim();
  if (!u || SKIP_SCHEME.test(u) || WRAPPED.test(u)) return u;
  try {
    const a = new URL(u, base);
    if (!/^https?:$/.test(a.protocol)) return u;
    const hash = a.hash; a.hash = '';
    return '/go?u=' + encodeURIComponent(a.href).replace(/'/g, '%27') + hash;
  } catch { return u; }
}

function rewriteCss(css, base) {
  return css
    .replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^'")\s]+))\s*\)/gi, (m, d, s, b) => {
      const u = d ?? s ?? b, q = d !== undefined ? '"' : s !== undefined ? "'" : '';
      return !u || SKIP_SCHEME.test(u) ? m : `url(${q}${wrap(u, base)}${q})`;
    })
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (m, q, u) => `@import ${q}${wrap(u, base)}${q}`);
}

// URLs may contain commas, so split the way browsers do: URL = run of non-spaces.
function rewriteSrcset(v, base) {
  const out = [];
  const re = /[\s,]*(\S*[^\s,])(,*)([^,]*)/g;
  let m;
  while ((m = re.exec(v))) {
    let desc = m[3];
    if (m[2]) { re.lastIndex -= desc.length; desc = ''; } // comma ended this candidate
    out.push((wrap(m[1], base) + ' ' + desc.trim()).trim());
  }
  return out.join(', ');
}

function clientScript(base) {
  const B = JSON.stringify(base).replace(/</g, '\\u003c');
  return `<script>(function(){
var B=${B};
function px(u){u=String(u);if(/^\\/go\\?u=https?%3A/i.test(u))return u;if(/^\\s*(#|data:|blob:|javascript:|about:|mailto:|tel:)/i.test(u))return u;
  var a;try{a=new URL(u,B)}catch(e){return u}
  if(a.origin===location.origin){if(a.pathname==='/go')return a.href;a=new URL(a.pathname+a.search+a.hash,B)}
  return '/go?u='+encodeURIComponent(a.href)}
// Proxied sites share one origin, so block service workers: one site's worker could intercept the others.
try{if(navigator.serviceWorker)navigator.serviceWorker.register=function(){return Promise.reject(new Error('disabled'))}}catch(e){}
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
    .replace(/(\s(?:href|src|poster|data-src)\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, v) => {
      const u = decode(v), w = wrap(u, base);
      return w === u.trim() ? m : `${pre}${q}${escAttr(w)}${q}`;
    })
    .replace(/(\s(?:data-)?srcset\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, v) => `${pre}${q}${escAttr(rewriteSrcset(decode(v), base))}${q}`)
    .replace(/(<style[^>]*>)([\s\S]*?)(<\/style>)/gi, (m, a, css, c) => a + rewriteCss(css, base) + c)
    .replace(/(\sstyle\s*=\s*)(["'])(.*?)\2/gi, (m, pre, q, v) => {
      const css = decode(v), out = rewriteCss(css, base);
      return out === css ? m : `${pre}${q}${escAttr(out)}${q}`;
    });
  const tag = clientScript(base);
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => m + tag) : tag + html;
}

/* ---------- proxy endpoint ---------- */
const DROP = new Set(['content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
  'content-encoding', 'content-length', 'transfer-encoding', 'set-cookie', 'strict-transport-security',
  'connection', 'keep-alive', 'location', 'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'permissions-policy', 'report-to', 'nel', 'alt-svc', 'link', 'refresh',
  'clear-site-data', 'service-worker-allowed', 'access-control-allow-origin', 'access-control-allow-credentials', 'upgrade', 'trailer']);

const send = (res, code, body, type = 'text/plain; charset=utf-8') => { res.writeHead(code, { 'content-type': type }); res.end(body); };

function readAll(stream, max) {
  return new Promise((ok, no) => {
    const chunks = []; let size = 0;
    stream.on('data', d => {
      size += d.length;
      if (size > max) { no(Object.assign(new Error('too large'), { code: 'ETOOBIG' })); stream.pause(); }
      else chunks.push(d);
    });
    stream.on('end', () => ok(Buffer.concat(chunks)));
    stream.on('error', no);
    stream.on('aborted', () => no(new Error('aborted')));
  });
}

function upstream(target, method, headers, body) {
  return new Promise((ok, no) => {
    const lib = target.protocol === 'https:' ? https : http;
    const r = lib.request(target, { method, headers, lookup: safeLookup }, ok);
    r.setTimeout(IDLE_MS, () => r.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
    r.on('error', no);
    r.end(body);
  });
}

async function go(req, res, u, session) {
  let target;
  try { target = new URL(u); } catch { return send(res, 400, 'Invalid address.'); }
  if (!/^https?:$/.test(target.protocol)) return send(res, 400, 'Only http and https addresses work.');
  const bare = target.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(bare) && isPrivateIp(bare)) return send(res, 403, 'Blocked: private address'); // literal IPs skip lookup
  if (req.headers['service-worker']) return send(res, 403, 'Service workers are disabled.');
  const method = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) ? req.method : 'GET';

  // The proxied page that made this request, so Referer/Origin are what the site expects.
  let from;
  try { from = new URL(new URL(req.headers.referer).searchParams.get('u')); } catch {}
  const headers = {
    'user-agent': UA,
    accept: req.headers.accept || '*/*',
    'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
    'accept-encoding': req.headers.range ? 'identity' : 'gzip, deflate, br',
  };
  if (from && /^https?:$/.test(from.protocol)) headers.referer = from.origin === target.origin ? from.href : from.origin + '/';
  if (req.headers.range) headers.range = req.headers.range;
  if (req.headers['x-requested-with']) headers['x-requested-with'] = req.headers['x-requested-with'];
  const cookie = cookieHeader(session.jar, target);
  if (cookie) headers.cookie = cookie;
  let body;
  if (method !== 'GET' && method !== 'HEAD') {
    try { body = await readAll(req, MAX_POST); }
    catch (e) { return send(res, e.code === 'ETOOBIG' ? 413 : 400, 'Request body rejected.'); }
    headers['content-type'] = req.headers['content-type'] || 'application/x-www-form-urlencoded';
    headers['content-length'] = body.length;
    headers.origin = (from || target).origin;
  }

  let r;
  try { r = await upstream(target, method, headers, body); }
  catch (e) {
    if (e.code === 'EPRIVATE') return send(res, 403, 'Blocked: private address');
    return send(res, e.code === 'ETIMEDOUT' ? 504 : 502, `Could not reach ${target.host} (${e.code || e.message}).`);
  }
  storeCookies(session.jar, target, r.headers['set-cookie']);

  const out = {};
  for (const [k, v] of Object.entries(r.headers)) if (!DROP.has(k)) out[k] = v;
  if (r.headers.location) out.location = wrap(r.headers.location, target.href);

  const ct = r.headers['content-type'] || '';
  const enc = (r.headers['content-encoding'] || '').toLowerCase();
  const unzip = enc === 'gzip' ? zlib.createGunzip() : enc === 'br' ? zlib.createBrotliDecompress() : enc === 'deflate' ? zlib.createInflate() : null;
  const empty = method === 'HEAD' || r.statusCode === 204 || r.statusCode === 304;
  const isHtml = /text\/html/i.test(ct), isCss = /text\/css/i.test(ct);
  let stream = r;
  if (unzip && !empty) stream = pipeline(r, unzip, () => {});

  if (empty || !(isHtml || isCss) || r.statusCode === 206) { // stream: video, downloads, images...
    if (!unzip) {
      if (enc) out['content-encoding'] = enc;
      if (r.headers['content-length']) out['content-length'] = r.headers['content-length'];
    }
    res.writeHead(r.statusCode, out);
    if (empty) { r.resume(); return res.end(); }
    return pipeline(stream, res, () => {});
  }

  let buf;
  try { buf = await readAll(stream, MAX_REWRITE); }
  catch (e) { r.destroy(); return send(res, 502, e.code === 'ETOOBIG' ? 'Page too large to rewrite.' : 'The site stopped responding.'); }
  let text;
  try { text = new TextDecoder((/charset=["']?([^;"'\s]+)/i.exec(ct) || [, 'utf-8'])[1]).decode(buf); } catch { text = buf.toString('utf8'); }
  out['content-type'] = `text/${isHtml ? 'html' : 'css'}; charset=utf-8`;
  res.writeHead(r.statusCode, out);
  res.end(isHtml ? rewriteHtml(text, target.href) : rewriteCss(text, target.href));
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

// Finds <a> tags by class whatever order their attributes are in.
function anchors(html, cls) {
  const found = [];
  const re = /<a\b([^>]*)>([\s\S]*?)<\/a>/g;
  const has = new RegExp(`class=["'][^"']*\\b${cls}\\b`);
  let m;
  while ((m = re.exec(html))) {
    if (!has.test(m[1])) continue;
    const href = /\bhref=["']([^"']+)["']/.exec(m[1]);
    if (href) found.push({ href: href[1], text: m[2], start: m.index, end: re.lastIndex });
  }
  return found;
}

function parseDdg(html, linkClass, snippetClass) {
  const links = anchors(html, linkClass);
  const out = [];
  for (let i = 0; i < links.length && out.length < 20; i++) {
    const url = ddgUrl(links[i].href);
    if (!url) continue;
    const rest = html.slice(links[i].end, links[i + 1] ? links[i + 1].start : html.length);
    const sn = new RegExp(`class=["']${snippetClass}["'][^>]*>([\\s\\S]*?)</(?:a|div|td)>`).exec(rest);
    out.push({ title: strip(links[i].text), url, snippet: sn ? strip(sn[1]) : '' });
  }
  return out;
}

async function ddgHtml(q) {
  return parseDdg(await getText('https://html.duckduckgo.com/html/?q=' + encodeURIComponent(q)), 'result__a', 'result__snippet');
}

async function ddgLite(q) {
  const html = await getText('https://lite.duckduckgo.com/lite/', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'q=' + encodeURIComponent(q),
  });
  return parseDdg(html, 'result-link', 'result-snippet');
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

const cache = new Map(); // query -> { at, rows }

async function usable(name, fn, q) {
  const rows = (await fn(q)).filter(x => x && /^https?:\/\//i.test(x.url || '') && x.title).slice(0, 20);
  if (!rows.length) throw new Error(`${name}: no results`);
  return rows;
}

async function search(q) {
  const hit = cache.get(q);
  if (hit && Date.now() - hit.at < 300000) return hit.rows;
  let rows;
  const reasons = [];
  if (SEARXNG_URL) { // your own instance goes first; public engines are the fallback
    try { rows = await usable('SearXNG', searxng, q); } catch (e) { reasons.push('SearXNG: ' + e.message); }
  }
  if (!rows) {
    try {
      rows = await Promise.any([['DuckDuckGo', ddgHtml], ['DuckDuckGo Lite', ddgLite], ['Bing', bing]].map(([n, f]) => usable(n, f, q)));
    } catch (e) {
      throw new Error('All search providers failed. ' + reasons.concat((e.errors || []).map(x => x.message)).join(' | '));
    }
  }
  cache.delete(q);
  cache.set(q, { at: Date.now(), rows });
  if (cache.size > 200) cache.delete(cache.keys().next().value);
  return rows;
}

/* ---------- servers: the app and proxied pages live on different origins ---------- */
function proxyOrigin(req) {
  if (PROXY_ORIGIN) return PROXY_ORIGIN;
  const host = new URL('http://' + (req.headers.host || 'localhost')).hostname;
  return `http://${host}:${PROXY_PORT}`;
}
const isProxyHost = req => PROXY_ORIGIN && req.headers.host === new URL(PROXY_ORIGIN).host;

async function handle(req, res, proxied) {
  try {
    const url = new URL(req.url, 'http://x');
    if (proxied) {
      if (url.pathname !== '/go') return send(res, 404, 'Not found');
      const t = tickets.get(url.searchParams.get('t'));
      if (t) { // hand the login over to this hostname, then drop the ticket from the address
        tickets.delete(url.searchParams.get('t'));
        setSid(res, t);
        res.writeHead(307, { location: '/go?u=' + encodeURIComponent(url.searchParams.get('u') || '') });
        return res.end();
      }
      const session = authorize(req, res);
      return session && await go(req, res, url.searchParams.get('u') || '', session);
    }
    const session = authorize(req, res);
    if (!session) return;
    if (url.pathname === '/go') {
      if (SINGLE_ORIGIN) return await go(req, res, url.searchParams.get('u') || '', session);
      let extra = '';
      if (PROXY_ORIGIN) {
        const t = crypto.randomBytes(16).toString('hex');
        tickets.set(t, session.sid);
        setTimeout(() => tickets.delete(t), 30000).unref();
        extra = '&t=' + t;
      }
      res.writeHead(307, { location: proxyOrigin(req) + url.pathname + url.search + extra });
      return res.end();
    }
    if (url.pathname === '/api/search') {
      const q = (url.searchParams.get('q') || '').trim().slice(0, 500);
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
}

if (!PASSWORD && !/^(127\.|::1$|localhost$)/.test(HOST)) {
  console.error('Set PASSWORD before listening on ' + HOST);
  process.exit(1);
}
http.createServer((req, res) => handle(req, res, isProxyHost(req))).listen(PORT, HOST, () => console.log(`Halo is running at http://localhost:${PORT}`));
if (!SINGLE_ORIGIN) http.createServer((req, res) => handle(req, res, true)).listen(PROXY_PORT, HOST);
