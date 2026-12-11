// Utilidades de red con protección SSRF (no permite escanear redes internas).
const dns = require('dns').promises;
const net = require('net');
const tls = require('tls');

const { Agent, fetch: ufetch } = require('undici');
const insecureAgent = new Agent({ connect: { rejectUnauthorized: false } });

const UA = 'Mozilla/5.0 (compatible; CentinelaScanner/1.0; analisis-pasivo)';
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  if (v.startsWith('::ffff:')) return isPrivateIp(v.slice(7));
  return v === '::1' || v === '::' || v.startsWith('fc') || v.startsWith('fd') || v.startsWith('fe80');
}

async function assertPublicHost(host) {
  if (ALLOW_PRIVATE) return;
  const addrs = net.isIP(host) ? [host] : (await dns.lookup(host, { all: true })).map(a => a.address);
  if (!addrs.length) throw new Error('No resuelve');
  for (const a of addrs) if (isPrivateIp(a)) throw new Error('Destino privado/interno bloqueado');
}

// fetch con timeout, redirecciones manuales verificadas y límite de bytes leídos
async function safeFetch(url, opts = {}) {
  const { timeout = 12000, maxBytes = 1_500_000, follow = true, maxRedirects = 6, method = 'GET', headers = {}, insecure = false, body: reqBody } = opts;
  let current = url;
  const chain = [];
  for (let i = 0; i <= maxRedirects; i++) {
    const u = new URL(current);
    if (!/^https?:$/.test(u.protocol)) throw new Error('Protocolo no permitido');
    await assertPublicHost(u.hostname);
    const res = await (insecure ? ufetch : fetch)(current, {
      method, body: reqBody, redirect: 'manual', signal: AbortSignal.timeout(timeout),
      headers: { 'User-Agent': UA, Accept: '*/*', ...headers },
      ...(insecure ? { dispatcher: insecureAgent } : {}),
    });
    chain.push({ url: current, status: res.status });
    const loc = res.headers.get('location');
    if (follow && res.status >= 300 && res.status < 400 && loc) {
      current = new URL(loc, current).toString();
      try { await res.body?.cancel(); } catch {}
      continue;
    }
    const body = await readLimited(res, maxBytes);
    return { status: res.status, headers: res.headers, url: current, chain, body, location: loc };
  }
  throw new Error('Demasiadas redirecciones');
}

async function readLimited(res, maxBytes) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value); total += value.length;
      if (total >= maxBytes) { try { await reader.cancel(); } catch {} break; }
    }
  } catch {}
  return Buffer.concat(chunks.map(c => Buffer.from(c)));
}

function tlsInfo(host, port = 443, extra = {}) {
  return new Promise(async (resolve) => {
    try { await assertPublicHost(host); } catch (e) { return resolve({ error: e.message }); }
    const sock = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 10000, ...extra }, () => {
      const cert = sock.getPeerCertificate();
      const out = {
        authorized: sock.authorized, authError: sock.authorizationError ? String(sock.authorizationError) : null,
        protocol: sock.getProtocol(), validTo: cert?.valid_to, validFrom: cert?.valid_from,
        issuer: cert?.issuer?.O || cert?.issuer?.CN, subject: cert?.subject?.CN, altNames: cert?.subjectaltname,
      };
      sock.end(); resolve(out);
    });
    sock.on('error', e => resolve({ error: e.code || e.message }));
    sock.on('timeout', () => { sock.destroy(); resolve({ error: 'timeout' }); });
  });
}

// Promise pool sencillo
async function pool(items, size, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (i < items.length) { const k = i++; try { out[k] = await fn(items[k], k); } catch (e) { out[k] = { error: e.message }; } }
  }));
  return out;
}

module.exports = { safeFetch, tlsInfo, assertPublicHost, isPrivateIp, pool, UA };
