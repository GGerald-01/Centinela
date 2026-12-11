// Centinela — interfaz
const $app = document.getElementById('app');
const SEV = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja', info: 'Info', ok: 'OK' };
const SEV_ORDER = ['critica', 'alta', 'media', 'baja', 'info', 'ok'];
const ACT = (f) => !['ok', 'info'].includes(f.sev);
const LOGO = '<svg viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="#10b981"/><path d="m11 16 3.5 3.5L21.5 12" stroke="#04120c" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const AREAS = [
  ['Conexión segura (HTTPS)', '🔒', 'HTTPS'], ['Cabeceras de seguridad', '🛡️', 'Cabeceras'], ['Cookies y sesiones', '🍪', 'Cookies'],
  ['Malware y código sospechoso', '🦠', 'Malware'], ['Claves y código expuesto', '🗝️', 'Claves'], ['Archivos expuestos', '📁', 'Archivos'],
  ['Accesos y logins', '🔑', 'Accesos y formularios'], ['WordPress / CMS', '🧩', 'CMS'], ['Software desactualizado', '⏳', 'Versiones y fallas'],
  ['Puertos y servicios', '🔌', 'Puertos'], ['Correo y dominio', '✉️', 'Correo y dominio'], ['Subdominios', '🌐', 'Subdominios'],
  ['Listas negras', '🚫', 'Listas negras y spam'], ['Privacidad y datos personales', '👁️', 'Privacidad'],
];
const GLOSS = {
  'HTTPS': 'Versión cifrada de la web: lo que se envía no puede ser leído por terceros. Se ve como el candado del navegador.',
  'SSL': 'Certificado que permite el HTTPS (el candado). Hoy técnicamente se llama TLS.',
  'TLS': 'Protocolo de cifrado que protege la conexión entre el visitante y la página.',
  'HSTS': 'Le ordena al navegador usar siempre HTTPS con este sitio, incluso si alguien intenta forzar la versión insegura.',
  'CSP': 'Content Security Policy: lista de qué código y de qué sitios puede ejecutarse en la página.',
  'CORS': 'Reglas que definen qué otros sitios pueden leer datos de esta página desde el navegador.',
  'SPF': 'Registro DNS que dice qué servidores pueden enviar correos a nombre del dominio.',
  'DMARC': 'Registro DNS que le dice a Gmail/Outlook qué hacer con correos falsos que usan el dominio.',
  'DNS': 'La "guía telefónica" de internet: traduce el dominio a la dirección del servidor y guarda registros como SPF.',
  'CNAME': 'Registro DNS que hace que un subdominio apunte a otro servicio (por ejemplo, a GitHub Pages).',
  'XML-RPC': 'Función antigua de WordPress para controlarlo a distancia. Hoy se usa sobre todo para ataques de contraseñas.',
  'phpMyAdmin': 'Panel web para administrar la base de datos. Nunca debería estar abierto al público.',
  'phishing': 'Engaño por correo o web falsa para robar contraseñas o datos.',
  'clickjacking': 'Truco que muestra tu página dentro de otra invisible para que el usuario haga clic sin saberlo.',
  'iframes': 'Marcos que muestran otra página dentro de la página actual.',
  'plugins': 'Complementos que agregan funciones a WordPress. Son la causa más común de hackeos.',
  'JavaScript': 'El lenguaje que ejecuta el navegador para dar funciones a la página.',
  'DKIM': 'Firma digital que demuestra que un correo realmente salió del dominio y no fue alterado.',
  'MTA-STS': 'Regla que obliga a que los correos que recibe el dominio viajen cifrados.',
  'CVE': 'Código público con que se registra una falla de seguridad conocida (por ejemplo CVE-2020-11022).',
  'Shodan': 'Buscador que registra qué servicios tiene abiertos cada servidor de internet.',
  'source maps': 'Archivos que permiten reconstruir el código fuente original de una aplicación web.',
  'XSS': 'Ataque que inyecta código malicioso en una página para robar sesiones o datos de los visitantes.',
};
let timers = [];
const later = (fn, ms) => { const t = setTimeout(fn, ms); timers.push(t); return t; };
const every = (fn, ms) => { const t = setInterval(fn, ms); timers.push(t); return t; };
const clearTimers = () => { timers.forEach(t => { clearTimeout(t); clearInterval(t); }); timers = []; };

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const gl = (s) => {
  let out = esc(s); const hits = [];
  for (const [t, tip] of Object.entries(GLOSS)) {
    const re = new RegExp(`(^|[^\\w-])(${t.replace(/[-.]/g, '\\$&')})(?![\\w-])`, t === t.toUpperCase() ? '' : 'i');
    out = out.replace(re, (m, pre, word) => { hits.push(`<span class="term" tabindex="0" data-tip="${esc(tip)}">${word}</span>`); return `${pre}\u0001${hits.length - 1}\u0002`; });
  }
  return out.replace(/\u0001(\d+)\u0002/g, (m, i) => hits[i]);
};
const md = (s) => {
  const parts = String(s || '').split(/```/);
  return parts.map((p, i) => i % 2 ? `<pre><code>${esc(p.replace(/^\w*\n/, ''))}</code></pre>` :
    esc(i ? p.replace(/^\n/, '') : p).replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/(https?:\/\/[^\s<)]+)/g, '<a href="$1" target="_blank" rel="noopener">$1</a>').replace(/\n/g, '<br>')).join('');
};
const fmtDate = (d) => new Date(d).toLocaleString('es-CL', { dateStyle: 'medium', timeStyle: 'short' });
const fmtSecs = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };
const api = async (url, opts = {}) => {
  const r = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opts, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (r.status === 401 && !url.includes('login')) { location.hash = '#/login'; throw new Error('auth'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Error');
  return j;
};
const settings = () => { try { return JSON.parse(localStorage.getItem('centinela_settings') || '{}'); } catch { return {}; } };
const saveSettings = (s) => { try { localStorage.setItem('centinela_settings', JSON.stringify(s)); } catch {} };

function toast(msg, kind = 'ok') {
  const t = document.createElement('div'); t.className = `toast ${kind}`; t.innerHTML = msg;
  document.body.appendChild(t); requestAnimationFrame(() => t.classList.add('in'));
  setTimeout(() => { t.classList.remove('in'); setTimeout(() => t.remove(), 300); }, 3200);
}
function addCopyButtons(root) {
  root.querySelectorAll('pre').forEach(pre => {
    if (pre.querySelector('.copy')) return;
    const b = document.createElement('button'); b.className = 'copy'; b.textContent = 'Copiar';
    b.onclick = async (e) => { e.stopPropagation(); try { await navigator.clipboard.writeText(pre.querySelector('code').innerText); b.textContent = '¡Copiado!'; setTimeout(() => b.textContent = 'Copiar', 1500); } catch {} };
    pre.appendChild(b);
  });
}

function shell(inner) {
  return `<header class="top noprint"><div class="brand" data-go="#/">${LOGO}Centinela</div>
  <div class="row"><button class="btn ghost sm" data-act="settings">Datos del informe</button><button class="btn ghost sm" data-act="logout">Salir</button></div></header>
  <main class="wrap">${inner}</main>`;
}

// ---------- Router ----------
async function route() {
  clearTimers();
  const h = location.hash || '#/';
  if (h === '#/login') return viewLogin();
  try { const me = await api('/api/me'); if (!me.authed) { location.hash = '#/login'; return; } } catch { return; }
  const m = h.match(/^#\/scan\/([\w-]+)(?:\/(\w+))?/);
  if (m) return viewScan(m[1], m[2] || 'admin');
  return viewHome();
}
window.addEventListener('hashchange', route);
document.addEventListener('click', async (e) => {
  const go = e.target.closest('[data-go]'); if (go) { location.hash = go.dataset.go; return; }
  const act = e.target.closest('[data-act]')?.dataset.act;
  if (act === 'logout') { await api('/api/logout', { method: 'POST' }); location.hash = '#/login'; }
  if (act === 'settings') openSettings();
});

// ---------- Login ----------
function viewLogin() {
  $app.innerHTML = `<div class="wrap"><div class="card login"><div class="brand" style="margin-bottom:14px">${LOGO}Centinela</div>
  <p class="muted" style="margin-top:0">Análisis de seguridad web</p>
  <form id="lf" class="grid"><div><label>Contraseña</label><input type="password" id="pw" autofocus></div>
  <button class="btn">Entrar</button><div class="err" id="le"></div></form></div></div>`;
  document.getElementById('lf').onsubmit = async (e) => {
    e.preventDefault();
    try { await api('/api/login', { method: 'POST', body: { password: document.getElementById('pw').value } }); location.hash = '#/'; }
    catch (er) { const el = document.getElementById('le'); el.textContent = er.message; el.parentElement.classList.remove('shake'); void el.offsetWidth; el.parentElement.classList.add('shake'); }
  };
}

// ---------- Inicio ----------
async function viewHome() {
  $app.innerHTML = shell(`
  <div class="card hero"><div class="radar small"><i></i><i></i><i></i><b>${LOGO}</b></div>
    <div style="flex:1;min-width:260px"><h2>Nuevo análisis</h2>
    <p class="muted" style="margin-top:0">Revisión pasiva: solo consulta lo que la página muestra públicamente. No ataca ni prueba contraseñas.</p>
    <form id="nf" class="grid" style="grid-template-columns:2fr 1fr;align-items:end">
      <div><label>Dirección de la página</label><input type="text" id="url" placeholder="ejemplo.cl" required autocomplete="off"></div>
      <div><label>Cliente / empresa (opcional)</label><input type="text" id="client" placeholder="Nombre del cliente"></div>
      <div style="grid-column:1/-1"><label>Notas internas (opcional)</label><input type="text" id="notes" placeholder="Ej: contacto, presupuesto, qué pidió"></div>
      <div style="grid-column:1/-1" class="row"><button class="btn" id="go">Analizar página →</button><span class="err" id="ne"></span></div>
    </form></div>
  </div>
  <div id="stats"></div>
  <div class="row spread" style="margin:26px 0 10px"><h2 style="margin:0">Historial</h2><input type="text" id="q" placeholder="Buscar…" style="max-width:240px"></div>
  <div class="hist" id="hist"><div class="skel"></div><div class="skel"></div></div>`);
  document.getElementById('nf').onsubmit = async (e) => {
    e.preventDefault(); const b = document.getElementById('go'); b.disabled = true; b.textContent = 'Iniciando…';
    try {
      const r = await api('/api/scans', { method: 'POST', body: { url: document.getElementById('url').value, client: document.getElementById('client').value, notes: document.getElementById('notes').value } });
      location.hash = `#/scan/${r.id}`;
    } catch (er) { document.getElementById('ne').textContent = er.message; b.disabled = false; b.textContent = 'Analizar página →'; }
  };
  const items = await api('/api/scans');
  const done = items.filter(i => i.status === 'done');
  if (done.length) {
    const tot = done.reduce((a, i) => a + i.toFix, 0), fx = done.reduce((a, i) => a + i.fixed, 0);
    document.getElementById('stats').innerHTML = `<div class="stats">
      <div class="stat"><b>${done.length}</b><span>páginas analizadas</span></div>
      <div class="stat"><b>${done.reduce((a, i) => a + (i.counts?.critica || 0) + (i.counts?.alta || 0), 0)}</b><span>problemas graves encontrados</span></div>
      <div class="stat"><b>${fx}<small>/${tot}</small></b><span>tareas arregladas</span></div></div>`;
  }
  const render = (q = '') => {
    const list = items.filter(i => (i.target + ' ' + (i.client || '')).toLowerCase().includes(q.toLowerCase()));
    document.getElementById('hist').innerHTML = list.length ? list.map((i, n) => `
      <div class="hitem" style="animation-delay:${n * 40}ms" data-go="#/scan/${i.id}">
        <div class="grade g-${i.grade || 'x'}">${i.grade || (i.status === 'error' ? '!' : '<span class="spin"></span>')}</div>
        <div style="flex:1;min-width:0"><div style="font-weight:600;overflow:hidden;text-overflow:ellipsis">${esc(i.target)}</div>
          <div class="meta">${i.client ? esc(i.client) + ' · ' : ''}${fmtDate(i.createdAt)}${i.status === 'error' ? ' · Error' : i.status !== 'done' ? ' · Analizando…' : ''}</div></div>
        ${i.counts ? `<div class="counts">${['critica', 'alta', 'media', 'baja'].filter(s => i.counts[s]).map(s => `<span class="pill s-${s}">${i.counts[s]} ${SEV[s]}</span>`).join('')}</div>
        <div class="mini"><div class="bar"><i style="width:${i.toFix ? i.fixed / i.toFix * 100 : 100}%"></i></div><span>${i.fixed}/${i.toFix}</span></div>` : ''}
      </div>`).join('') : '<p class="muted">Todavía no hay análisis.</p>';
  };
  render();
  document.getElementById('q').oninput = (e) => render(e.target.value);
}

// ---------- Análisis ----------
async function viewScan(id, tab) {
  let s;
  try { s = await api(`/api/scans/${id}`); } catch (e) { $app.innerHTML = shell(`<p>${esc(e.message)}</p>`); return; }
  if (s.status === 'queued' || s.status === 'running') return viewLive(s, tab);
  if (s.status === 'error') {
    $app.innerHTML = shell(`<div class="card"><h2>No se pudo analizar ${esc(s.target)}</h2><p class="err">${esc(s.error)}</p>
      <div class="row"><button class="btn" id="retry">Reintentar</button><button class="btn danger" id="del">Eliminar</button></div></div>`);
    document.getElementById('retry').onclick = () => rescan(s);
    document.getElementById('del').onclick = () => del(s);
    return;
  }
  renderResult(s, tab);
}

// ---------- Vista en vivo ----------
function viewLive(s, tab) {
  const seen = new Set();
  $app.innerHTML = shell(`
    <div class="card live-head">
      <div class="radar"><i></i><i></i><i></i><b>${LOGO}</b></div>
      <div style="flex:1;min-width:0">
        <div class="meta" id="lv-state">${s.status === 'queued' ? 'En cola…' : 'Analizando'}</div>
        <h2 style="margin:2px 0 10px;overflow-wrap:anywhere">${esc(s.target)}</h2>
        <div class="bar big"><i id="lv-bar" style="width:0%"></i></div>
        <div class="row spread meta" style="margin-top:6px"><span id="lv-pct">0%</span><span>⏱ <span id="lv-time">0 s</span></span></div>
      </div>
    </div>
    <div class="live-grid">
      <div class="card"><h3>Revisiones</h3><ol class="steps" id="lv-steps"></ol></div>
      <div class="card"><div class="row spread"><h3 style="margin:0">Hallazgos en vivo</h3><span class="meta" id="lv-count"></span></div>
        <div id="lv-feed" class="feed"><p class="muted" id="lv-empty">Los problemas aparecerán aquí a medida que se encuentren.</p></div></div>
    </div>`);
  const start = new Date(s.startedAt || s.createdAt).getTime();
  every(() => { const el = document.getElementById('lv-time'); if (el) el.textContent = fmtSecs(Date.now() - start); }, 250);

  const draw = (s) => {
    const steps = s.live?.steps;
    if (!steps) return;
    const done = steps.filter(x => ['done', 'skipped'].includes(x.status)).length;
    const pct = Math.round(done / steps.length * 100);
    document.getElementById('lv-bar').style.width = pct + '%';
    document.getElementById('lv-pct').textContent = `${pct}% · ${done} de ${steps.length} revisiones`;
    document.getElementById('lv-state').textContent = 'Analizando';
    document.getElementById('lv-steps').innerHTML = steps.map(x => {
      const icon = x.status === 'running' ? '<span class="spin"></span>' : x.status === 'done' ? (x.found ? `<span class="dot d-${x.worst}">${x.found}</span>` : '<span class="dot d-ok">✓</span>') : x.status === 'skipped' ? '<span class="dot d-skip">–</span>' : '<span class="dot d-pend"></span>';
      const res = x.status === 'done' ? (x.found ? `<span class="res r-${x.worst}">${x.found} problema${x.found > 1 ? 's' : ''}</span>` : x.note ? `<span class="res r-ok">✓ ${esc(x.note)}</span>` : '<span class="res r-ok">Sin problemas</span>') : x.status === 'skipped' ? `<span class="res r-skip">${esc(x.note || 'No aplica')}</span>` : x.status === 'running' ? `<span class="res r-run">Revisando…${x.note ? ` (${esc(x.note)})` : ''}</span>` : '';
      return `<li class="st st-${x.status}">${icon}<div style="flex:1;min-width:0"><div class="st-l">${esc(x.label)}</div><div class="meta">${esc(x.desc)}</div></div>
        <div style="text-align:right">${res}${x.endedAt && x.startedAt ? `<div class="meta">${fmtSecs(x.endedAt - x.startedAt)}</div>` : ''}</div></li>`;
    }).join('');
    const fs = (s.live.findings || []).filter(ACT);
    document.getElementById('lv-count').textContent = fs.length ? `${fs.length} encontrados` : '';
    if (fs.length) document.getElementById('lv-empty')?.remove();
    const feed = document.getElementById('lv-feed');
    for (const f of fs) {
      const k = f.key || f.id + f.title; if (seen.has(k)) continue; seen.add(k);
      const el = document.createElement('div'); el.className = `feed-i ${f.sev}`;
      el.innerHTML = `<span class="pill s-${f.sev}">${SEV[f.sev]}</span><div><div class="fxt">${esc(f.title)}</div><div class="meta">${esc(f.cat)}</div></div>`;
      feed.prepend(el);
    }
  };
  draw(s);
  const poll = async () => {
    let n; try { n = await api(`/api/scans/${s.id}`); } catch { return; }
    if (n.status === 'done') {
      document.getElementById('lv-bar').style.width = '100%';
      toast(`✓ Análisis listo: nota <b>${n.result.grade}</b>`);
      later(() => { clearTimers(); renderResult(n, tab, true); }, 600);
      return;
    }
    if (n.status === 'error') return viewScan(s.id, tab);
    draw(n); later(poll, 900);
  };
  later(poll, 900);
}

async function rescan(s) { const r = await api('/api/scans', { method: 'POST', body: { url: s.target, client: s.client, notes: s.notes } }); location.hash = `#/scan/${r.id}`; }
async function del(s) { if (!confirm('¿Eliminar este análisis?')) return; await api(`/api/scans/${s.id}`, { method: 'DELETE' }); location.hash = '#/'; }

// ---------- Resultado ----------
function gauge(R, animate) {
  const C = 2 * Math.PI * 52, col = { A: '#10b981', B: '#22c55e', C: '#eab308', D: '#f97316', F: '#ef4444' }[R.grade];
  return `<div class="gauge"><svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" class="g-track"/>
    <circle cx="60" cy="60" r="52" class="g-val" stroke="${col}" stroke-dasharray="${C}" stroke-dashoffset="${animate ? C : C * (1 - R.score / 100)}" data-target="${C * (1 - R.score / 100)}"/></svg>
    <div class="g-in"><b style="color:${col}">${R.grade}</b><span id="g-num">${animate ? 0 : R.score}</span><small>/100</small></div></div>`;
}
function animateGauge(R) {
  const c = document.querySelector('.g-val'); if (!c) return;
  requestAnimationFrame(() => { c.style.strokeDashoffset = c.dataset.target; });
  const el = document.getElementById('g-num'); const t0 = performance.now();
  const tick = (t) => { const p = Math.min(1, (t - t0) / 1100); el.textContent = Math.round(R.score * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}
function areaState(R, cat) {
  const fs = R.findings.filter(f => f.cat === cat);
  const act = fs.filter(ACT);
  if (act.length) { const worst = act.map(f => f.sev).sort((a, b) => SEV_ORDER.indexOf(a) - SEV_ORDER.indexOf(b))[0]; return { st: worst, txt: `${act.length} problema${act.length > 1 ? 's' : ''}`, n: act.length }; }
  if (fs.some(f => f.id === 'blacklist_unchecked')) return { st: 'skip', txt: 'No verificado', n: 0 };
  const stepOf = { 'Correo y dominio': 'correo', 'Subdominios': 'subdominios', 'Puertos y servicios': 'puertos' }[cat];
  const stp = stepOf && (R.steps || []).find(x => x.id === stepOf);
  if (stp && stp.status === 'skipped') return { st: 'skip', txt: 'No verificado', n: 0 };
  if (fs.some(f => f.managed)) return { st: 'ok', txt: 'Lo maneja la plataforma', n: 0 };
  return { st: 'ok', txt: 'Aprobado', n: 0 };
}

function renderResult(s, tab, animate = false) {
  const R = s.result;
  const tot = R.counts.critica + R.counts.alta + R.counts.media + R.counts.baja;
  const areas = AREAS.filter(([cat]) => cat !== 'WordPress / CMS' || R.findings.some(f => f.cat === cat)).map(([cat, ic, short]) => ({ cat, ic, short, ...areaState(R, cat) }));
  const okAreas = areas.filter(a => a.st === 'ok').length;
  $app.innerHTML = shell(`
    <div class="card noprint res-head">
      ${gauge(R, animate)}
      <div style="flex:1;min-width:240px">
        <div class="row spread" style="align-items:flex-start"><div><h2 style="margin:0">${esc(R.host)}</h2>
          <div class="meta">${s.client ? esc(s.client) + ' · ' : ''}${fmtDate(R.scannedAt)} · ${fmtSecs(R.durationMs)}${R.pagesScanned ? ` · ${R.pagesScanned} páginas revisadas` : ''}</div>
          ${R.platform?.label ? `<div class="chips" style="margin-top:6px">${R.platform.all.map(p => `<span class="chip">${esc({ nextjs: 'Next.js', vercel: 'Vercel', netlify: 'Netlify', cloudflare: 'Cloudflare', apache: 'Apache', nginx: 'Nginx', litespeed: 'LiteSpeed', iis: 'IIS', wix: 'Wix', shopify: 'Shopify', squarespace: 'Squarespace', webflow: 'Webflow' }[p] || p)}</span>`).join('')}${R.dnsProvider ? `<span class="chip">DNS: ${esc(R.dnsProvider)}</span>` : ''}</div>` : ''}</div>
          <div class="row"><button class="btn ghost sm" id="rescan">↻ Volver a analizar</button><button class="btn danger sm" id="del">Eliminar</button></div></div>
        <div class="sevbar">${['critica', 'alta', 'media', 'baja'].filter(v => R.counts[v]).map(v => `<i class="b-${v}" style="flex:${R.counts[v]}" title="${R.counts[v]} ${SEV[v]}"></i>`).join('') || '<i class="b-ok" style="flex:1"></i>'}</div>
        <div class="counts">${['critica', 'alta', 'media', 'baja'].map(v => `<button class="pill s-${v} pf" data-sev="${v}">${R.counts[v]} ${SEV[v]}</button>`).join('')}<span class="meta" style="align-self:center">${tot ? `${tot} por arreglar` : 'Sin problemas 🎉'}</span></div>
        <div id="diff"></div>
      </div>
    </div>
    <div class="row spread noprint" style="margin:20px 0 10px"><h3 style="margin:0">Áreas revisadas</h3><span class="meta">${okAreas} de ${areas.length} aprobadas</span></div>
    <div class="areas noprint">${areas.map((a, n) => `<button class="area a-${a.st}" data-cat="${esc(a.cat)}" style="animation-delay:${n * 35}ms"><span class="a-ic">${a.ic}</span><span class="a-t">${esc(a.short)}</span><span class="a-s">${a.st === 'ok' ? '✓ ' : ''}${esc(a.txt)}</span></button>`).join('')}</div>
    ${perfPanel(R)}
    <div class="tabs noprint"><button class="tab ${tab === 'admin' ? 'on' : ''}" data-go="#/scan/${s.id}/admin">Panel admin · qué arreglar</button>
      <button class="tab ${tab === 'cliente' ? 'on' : ''}" data-go="#/scan/${s.id}/cliente">Informe para el cliente</button></div>
    <div id="body"></div>`);
  if (animate) animateGauge(R);
  document.getElementById('rescan').onclick = () => rescan(s);
  document.getElementById('del').onclick = () => del(s);
  compare(s);
  if (tab === 'cliente') {
    renderClient(s);
    document.querySelectorAll('.area,.pf').forEach(b => b.onclick = () => { location.hash = `#/scan/${s.id}/admin`; });
  } else renderAdmin(s);
}

async function compare(s) {
  try {
    const list = await api('/api/scans');
    const norm = (t) => t.replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/$/, '');
    const prev = list.find(i => i.id !== s.id && i.status === 'done' && norm(i.target) === norm(s.target) && i.createdAt < s.createdAt);
    if (!prev) return;
    const p = await api(`/api/scans/${prev.id}`);
    const act = (r) => new Set(r.findings.filter(ACT).map(f => f.id));
    const a = act(p.result), b = act(s.result);
    const solved = [...a].filter(x => !b.has(x)), nuevos = [...b].filter(x => !a.has(x));
    const el = document.getElementById('diff'); if (!el) return;
    const delta = s.result.score - p.result.score;
    el.innerHTML = `<div class="diff">Comparado con el ${fmtDate(p.createdAt)}: nota <b>${p.result.grade} → ${s.result.grade}</b> (${delta >= 0 ? '+' : ''}${delta} pts) · <b style="color:var(--ok)">${solved.length} resueltos</b> · <b style="color:var(--alta)">${nuevos.length} nuevos</b>
      ${solved.length ? `<div class="meta">✓ ${solved.map(x => esc(p.result.findings.find(f => f.id === x).title)).join(' · ')}</div>` : ''}
      ${nuevos.length ? `<div class="meta">+ ${nuevos.map(x => esc(s.result.findings.find(f => f.id === x).title)).join(' · ')}</div>` : ''}</div>`;
  } catch {}
}

// ---------- Velocidad y SEO ----------
function ring(v, label, light = false) {
  if (v == null) return `<div class="ring"><div class="ring-c" style="--p:0;--c:#475569"><b>–</b></div><span>${label}</span></div>`;
  const c = v >= 90 ? '#10b981' : v >= 50 ? '#eab308' : '#ef4444';
  return `<div class="ring ${light ? 'light' : ''}"><div class="ring-c" style="--p:${v};--c:${c}"><b>${v}</b></div><span>${label}</span></div>`;
}
function seoChecks(seo) {
  if (!seo) return [];
  return [
    [!!seo.title && seo.title.length >= 10 && seo.title.length <= 65, `Título de la página${seo.title ? `: "${seo.title.slice(0, 60)}"` : ' ausente'}${seo.title && seo.title.length > 65 ? ' (muy largo)' : ''}`],
    [seo.description.length >= 50, seo.description ? `Meta descripción (${seo.description.length} caracteres)` : 'Sin meta descripción (el texto que muestra Google)'],
    [seo.h1 === 1, seo.h1 === 1 ? 'Un título principal (H1)' : `${seo.h1} títulos H1 (lo ideal es 1)`],
    [!!seo.lang, seo.lang ? `Idioma declarado: ${seo.lang}` : 'No declara el idioma de la página'],
    [seo.viewport, seo.viewport ? 'Adaptada a celulares (viewport)' : 'No declara adaptación a celulares'],
    [seo.og, seo.og ? 'Vista previa para redes sociales (Open Graph)' : 'Sin vista previa para WhatsApp/redes (Open Graph)'],
    [seo.sitemap, seo.sitemap ? 'Mapa del sitio (sitemap.xml)' : 'Sin sitemap.xml'],
    [!!seo.canonical, seo.canonical ? 'URL canónica definida' : 'Sin URL canónica'],
    [seo.noAlt === 0, seo.images ? `${seo.images - seo.noAlt} de ${seo.images} imágenes con texto alternativo` : 'Sin imágenes en la portada'],
    [!seo.noindex, seo.noindex ? '⚠ La página está bloqueada para Google (noindex)' : 'Visible para buscadores'],
  ];
}
function perfPanel(R, light = false) {
  const P = R.perf; if (!P) return '';
  const ps = P.pagespeed || {}; const checks = seoChecks(P.seo);
  const okN = checks.filter(c => c[0]).length;
  const m = ps.metrics || {};
  const met = (k, l) => m[k] ? `<div class="met"><span>${l}</span><b class="${m[k].score >= .9 ? 'gd' : m[k].score >= .5 ? 'md' : 'bd'}">${esc(m[k].value)}</b></div>` : '';
  return `<div class="${light ? 'perf-r' : 'card noprint perf'}" style="${light ? '' : 'margin-top:14px'}">
    <div class="row spread"><h3 style="margin:0">⚡ Velocidad y SEO <span class="meta" style="font-weight:400">· no afecta la nota de seguridad</span></h3>${ps.field ? `<span class="chip">Usuarios reales: ${{ FAST: 'rápida', AVERAGE: 'promedio', SLOW: 'lenta' }[ps.field] || ps.field}</span>` : ''}</div>
    ${ps.error ? `<p class="meta">${esc(ps.error)}</p>` : `<div class="rings">${ring(ps.scores?.performance, 'Velocidad (móvil)', light)}${ring(ps.scores?.seo, 'SEO', light)}${ring(ps.scores?.accessibility, 'Accesibilidad', light)}${ring(ps.scores?.bestPractices, 'Buenas prácticas', light)}</div>
      <div class="mets">${met('lcp', 'Carga del contenido principal')}${met('fcp', 'Primer contenido visible')}${met('tbt', 'Tiempo bloqueado')}${met('cls', 'Estabilidad visual')}</div>
      ${ps.opportunities?.length ? `<div class="lbl">Lo que más la haría más rápida</div><ul class="opps">${ps.opportunities.map(o => `<li>${esc(o.title)} <span class="meta">${esc(o.saving)}</span></li>`).join('')}</ul>` : ''}`}
    ${checks.length ? `<div class="lbl">SEO básico · ${okN} de ${checks.length} en orden</div><ul class="seo">${checks.map(([ok, t]) => `<li class="${ok ? 'ok' : 'no'}">${ok ? '✓' : '✗'} ${esc(t)}</li>`).join('')}</ul>` : ''}
  </div>`;
}

// ---------- Panel admin ----------
function renderAdmin(s) {
  const R = s.result; const body = document.getElementById('body');
  const F = { sev: new Set(), cat: null, q: '', showDone: true, showInfo: false };
  const open = new Set(R.findings.filter(f => ['critica', 'alta'].includes(f.sev) && !s.checklist[f.key]).map(f => f.key));
  const effort = { bajo: '⚡ Esfuerzo bajo', medio: '🔧 Esfuerzo medio', alto: '🧱 Esfuerzo alto' };
  const resolved = s.resolved || [];
  const actionable = () => R.findings.filter(ACT);

  document.querySelectorAll('.area').forEach(b => b.onclick = () => {
    F.cat = F.cat === b.dataset.cat ? null : b.dataset.cat;
    document.querySelectorAll('.area').forEach(x => x.classList.toggle('sel', x.dataset.cat === F.cat));
    if (F.cat) { F.showInfo = true; }
    draw(); body.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  document.querySelectorAll('.pf').forEach(b => b.onclick = () => {
    F.sev.has(b.dataset.sev) ? F.sev.delete(b.dataset.sev) : F.sev.add(b.dataset.sev);
    document.querySelectorAll('.pf').forEach(x => x.classList.toggle('off', F.sev.size > 0 && !F.sev.has(x.dataset.sev)));
    draw();
  });

  const card = (f) => {
    const can = ACT(f); const isDone = !!s.checklist[f.key]; const isOpen = open.has(f.key);
    const pf = f.platformFix || [];
    const isEmail = ['no_spf', 'spf_weak', 'no_dmarc', 'dmarc_none', 'dkim_missing', 'no_mta_sts'].includes(f.id);
    return `<div class="fx ${f.sev} ${isDone ? 'done' : ''} ${isOpen ? 'open' : ''}" data-card="${f.key}">
      <div class="fxh" data-tog="${f.key}">${can ? `<input type="checkbox" data-k="${f.key}" ${isDone ? 'checked' : ''} title="Marcar como arreglado">` : `<span class="dot d-${f.sev === 'ok' ? 'ok' : 'skip'}">${f.sev === 'ok' ? '✓' : 'i'}</span>`}
        <div style="flex:1;min-width:0"><div class="row" style="gap:8px"><span class="pill s-${f.sev}">${SEV[f.sev]}</span><span class="fxt">${gl(f.title)}</span></div>
        <div class="meta">${esc(f.cat)}${f.effort && can ? ' · ' + effort[f.effort] : ''}${pf.length ? ` · <span class="tagp">Solución para ${esc(pf[0].label)}</span>` : ''}${s.adminNotes?.[f.key] ? ' · 📝 con nota' : ''}</div></div>
        ${f.fix || f.evidence?.length ? '<span class="chev">⌄</span>' : ''}</div>
      <div class="fxb"><div class="fxb-in">
        ${f.evidence?.length ? `<div class="lbl">Evidencia</div><div class="ev">${f.evidence.map(e => `<div>${esc(e)}</div>`).join('')}</div>` : ''}
        ${can && f.client ? `<div class="lbl">Por qué importa</div><div class="fix muted">${gl(f.client)}</div>` : ''}
        ${pf.length ? `<div class="lbl">Cómo arreglarlo</div>${pf.length > 1 ? `<div class="ptabs">${pf.map((b, i) => `<button class="ptab ${i ? '' : 'on'}" data-pt="${f.key}" data-i="${i}">${esc(b.label)}</button>`).join('')}</div>` : `<div class="ptabs"><span class="ptab on">${esc(pf[0].label)}</span></div>`}
          ${pf.map((b, i) => `<div class="fix pfx" data-pb="${f.key}" data-i="${i}" ${i ? 'hidden' : ''}>${md(b.text)}</div>`).join('')}
          ${f.fix ? `<details><summary>Solución general / otras plataformas</summary><div class="fix">${md(f.fix)}</div></details>` : ''}`
        : (f.fix && (can || f.sev === 'info') ? `<div class="lbl">Cómo arreglarlo</div><div class="fix">${md(f.fix)}</div>` : '')}
        ${isEmail ? `<button class="btn sm" data-recheck>↻ Verificar ahora si ya está arreglado</button>` : ''}
        ${can ? `<textarea class="note" data-n="${f.key}" placeholder="Notas (qué hiciste, cuánto cobrar, pendiente…)">${esc(s.adminNotes?.[f.key] || '')}</textarea>` : ''}
      </div></div></div>`;
  };

  const draw = () => {
    const act = actionable();
    const done = act.filter(f => s.checklist[f.key]).length + resolved.length, total = act.length + resolved.length;
    const q = F.q.toLowerCase();
    const list = R.findings.filter(f =>
      (F.showInfo || ACT(f)) && (F.showDone || !s.checklist[f.key]) && (!F.sev.size || F.sev.has(f.sev)) && (!F.cat || f.cat === F.cat) &&
      (!q || (f.title + ' ' + f.cat + ' ' + (f.evidence || []).join(' ')).toLowerCase().includes(q)));
    const bundle = R.bundle && R.bundle.covers.some(id => act.some(f => f.id === id && !s.checklist[f.key])) ? R.bundle : null;
    body.innerHTML = `
      <div class="card prog"><div class="row spread"><b>Progreso de reparación</b><span class="muted">${done} de ${total} tareas${total && done === total ? ' · ¡Todo listo! 🎉' : ''}</span></div>
        <div class="bar big" style="margin-top:8px"><i style="width:${total ? done / total * 100 : 100}%"></i></div>
        ${total && done === total ? '<div class="row" style="margin-top:10px"><span class="muted" style="flex:1">Vuelve a analizar para confirmar que todo quedó resuelto y entregar el informe final.</span><button class="btn sm" id="rescan2">↻ Analizar de nuevo</button></div>' : ''}</div>
      ${bundle ? `<div class="card bundle"><div class="row spread"><div><b>⚡ Arreglo combinado para ${esc(bundle.platform)}</b><div class="meta">Un solo cambio resuelve ${bundle.covers.length} problemas: ${bundle.covers.map(id => esc(R.findings.find(f => f.id === id)?.title || id)).join(' · ')}</div></div>
        <button class="btn sm" id="bundleDone">Marcar los ${bundle.covers.length} como arreglados</button></div><div class="fix">${md(bundle.text)}</div></div>` : ''}
      <div class="toolbar">
        <input type="text" id="fq" placeholder="🔍 Buscar en hallazgos…" value="${esc(F.q)}" style="max-width:260px">
        ${F.cat ? `<button class="btn ghost sm on" id="clrCat">Área: ${esc(F.cat)} ✕</button>` : ''}
        <button class="btn ghost sm ${F.showDone ? '' : 'on'}" id="tDone">${F.showDone ? 'Ocultar' : 'Mostrar'} arreglados</button>
        <button class="btn ghost sm ${F.showInfo ? 'on' : ''}" id="tInfo">${F.showInfo ? 'Ocultar' : 'Mostrar'} info y aprobados</button>
        <button class="btn ghost sm" id="expand">Abrir todo</button>
        <button class="btn ghost sm" id="copy">Copiar lista de tareas</button>
      </div>
      <div id="list">${list.length ? list.map(card).join('') : '<div class="card muted empty">Nada que mostrar con estos filtros. 🎉</div>'}</div>
      ${resolved.length ? `<h3 style="margin-top:22px">Resueltos y verificados</h3>${resolved.map(r => `<div class="fx ok done"><div class="fxh"><span class="dot d-ok">✓</span><div style="flex:1"><span class="fxt">${esc(r.title)}</span><div class="meta">${esc(r.cat)} · verificado ${fmtDate(r.at)}</div></div></div></div>`).join('')}` : ''}`;
    addCopyButtons(body);

    body.querySelectorAll('[data-tog]').forEach(h => h.onclick = (e) => {
      if (e.target.closest('input,.term')) return;
      const k = h.dataset.tog; open.has(k) ? open.delete(k) : open.add(k);
      h.parentElement.classList.toggle('open');
    });
    body.querySelectorAll('input[data-k]').forEach(cb => cb.onchange = async () => {
      s.checklist[cb.dataset.k] = cb.checked;
      if (cb.checked) open.delete(cb.dataset.k);
      api(`/api/scans/${s.id}`, { method: 'PATCH', body: { checklist: { [cb.dataset.k]: cb.checked } } });
      const act = actionable(); const left = act.filter(f => !s.checklist[f.key]).length;
      toast(cb.checked ? (left ? `✓ Marcado como arreglado · quedan ${left}` : '🎉 ¡Todas las tareas listas!') : 'Desmarcado', cb.checked ? 'ok' : 'info');
      draw();
    });
    body.querySelectorAll('textarea[data-n]').forEach(t => t.onchange = () => {
      s.adminNotes = s.adminNotes || {}; s.adminNotes[t.dataset.n] = t.value;
      api(`/api/scans/${s.id}`, { method: 'PATCH', body: { adminNotes: { [t.dataset.n]: t.value } } }); toast('Nota guardada', 'info');
    });
    body.querySelectorAll('[data-pt]').forEach(b => b.onclick = () => {
      body.querySelectorAll(`[data-pt="${b.dataset.pt}"]`).forEach(x => x.classList.toggle('on', x === b));
      body.querySelectorAll(`[data-pb="${b.dataset.pt}"]`).forEach(x => x.hidden = x.dataset.i !== b.dataset.i);
    });
    body.querySelectorAll('[data-recheck]').forEach(b => b.onclick = async () => {
      b.disabled = true; b.innerHTML = '<span class="spin"></span> Consultando DNS…';
      try {
        const r = await api(`/api/scans/${s.id}/recheck-email`, { method: 'POST' });
        if (r.resolved.length) toast(`🎉 Resuelto: ${r.resolved.map(esc).join(' · ')}`);
        else toast(`Todavía pendiente: ${r.pending.map(esc).join(' · ')}. Los cambios de DNS pueden tardar unos minutos.`, 'warn');
        const n = await api(`/api/scans/${s.id}`); renderResult(n, 'admin');
      } catch (e) { toast(esc(e.message), 'warn'); b.disabled = false; b.textContent = '↻ Verificar ahora'; }
    });
    const q1 = document.getElementById('fq'); q1.oninput = () => { F.q = q1.value; const pos = q1.selectionStart; draw(); const n = document.getElementById('fq'); n.focus(); n.setSelectionRange(pos, pos); };
    document.getElementById('tDone').onclick = () => { F.showDone = !F.showDone; draw(); };
    document.getElementById('tInfo').onclick = () => { F.showInfo = !F.showInfo; draw(); };
    document.getElementById('clrCat')?.addEventListener('click', () => { F.cat = null; document.querySelectorAll('.area').forEach(x => x.classList.remove('sel')); draw(); });
    document.getElementById('expand').onclick = () => { list.forEach(f => open.add(f.key)); draw(); };
    document.getElementById('rescan2')?.addEventListener('click', () => rescan(s));
    document.getElementById('bundleDone')?.addEventListener('click', async () => {
      const keys = actionable().filter(f => R.bundle.covers.includes(f.id)).map(f => f.key);
      keys.forEach(k => s.checklist[k] = true);
      await api(`/api/scans/${s.id}`, { method: 'PATCH', body: { checklist: Object.fromEntries(keys.map(k => [k, true])) } });
      toast(`✓ ${keys.length} tareas marcadas como arregladas`); draw();
    });
    document.getElementById('copy').onclick = async (e) => {
      const txt = `Tareas de seguridad — ${R.host} (${fmtDate(R.scannedAt)})\n\n` + actionable().map(f => `[${s.checklist[f.key] ? 'x' : ' '}] (${SEV[f.sev]}) ${f.title}${f.evidence?.length ? '\n    ' + f.evidence.slice(0, 5).join('\n    ') : ''}`).join('\n');
      try { await navigator.clipboard.writeText(txt); toast('Lista copiada al portapapeles'); } catch { prompt('Copia la lista:', txt); }
    };
  };
  draw();
}

// ---------- Informe cliente ----------
function execSummary(R) {
  const c = R.counts; const parts = [];
  const tot = c.critica + c.alta + c.media + c.baja;
  if (!tot) return `El análisis no encontró problemas de seguridad relevantes en ${esc(R.host)}. La página cumple con las buenas prácticas revisadas. Se recomienda repetir esta revisión periódicamente.`;
  parts.push(`El análisis de <b>${esc(R.host)}</b> encontró <b>${tot} punto${tot > 1 ? 's' : ''} a mejorar</b>.`);
  if (c.critica) parts.push(`<b>${c.critica} ${c.critica > 1 ? 'son críticos' : 'es crítico'}</b> y ${c.critica > 1 ? 'requieren' : 'requiere'} atención inmediata: ${c.critica > 1 ? 'exponen' : 'expone'} la página a un riesgo alto de hackeo, robo de datos o daño a la reputación.`);
  if (c.alta) parts.push(`${c.alta} de prioridad alta ${c.alta > 1 ? 'deberían' : 'debería'} corregirse en los próximos días.`);
  if (c.media + c.baja) parts.push(`${c.media + c.baja > 1 ? `Los ${c.media + c.baja} restantes son mejoras` : 'El punto restante es una mejora'} de protección recomendada${c.media + c.baja > 1 ? 's' : ''}.`);
  const top = R.findings.filter(f => ['critica', 'alta'].includes(f.sev)).slice(0, 3).map(f => esc(f.title));
  if (top.length) parts.push(`Lo más urgente: ${top.join('; ')}.`);
  parts.push('La mayoría de estos problemas se pueden resolver en poco tiempo y sin rediseñar la página.');
  return parts.join(' ');
}

function renderClient(s) {
  const R = s.result; const st = settings(); const body = document.getElementById('body');
  const groups = ['critica', 'alta', 'media', 'baja'].map(sv => [sv, R.findings.filter(f => f.sev === sv)]).filter(([, l]) => l.length);
  const oks = R.findings.filter(f => f.sev === 'ok');
  const areas = AREAS.filter(([cat]) => cat !== 'WordPress / CMS' || R.findings.some(f => f.cat === cat)).map(([cat, ic, short]) => ({ ic, short, ...areaState(R, cat) }));
  const gradeTxt = { A: 'Muy bien protegida', B: 'Buena, con mejoras menores', C: 'Protección regular', D: 'Protección débil', F: 'En riesgo' }[R.grade];
  body.innerHTML = `
    <div class="toolbar noprint"><button class="btn" id="pdf">⬇ Descargar PDF / imprimir</button>
      <span class="muted" style="align-self:center;font-size:13px">En el diálogo de impresión elige "Guardar como PDF". Pasa el mouse por los términos subrayados para ver su explicación.</span></div>
    <article class="report">
      <div class="rhead"><div>
        <div class="rbrand">${LOGO.replace('<svg', '<svg width="18" height="18"')} Informe de seguridad web</div>
        <h1>${esc(R.host)}</h1>
        <div class="rmeta">${s.client ? `Cliente: <b>${esc(s.client)}</b><br>` : ''}Fecha del análisis: ${fmtDate(R.scannedAt)}<br>Tipo: revisión externa no invasiva</div>
      </div>
      <div class="rgrade"><div class="grade g-${R.grade}">${R.grade}</div><div style="font-size:12px;color:#475569;max-width:120px">${gradeTxt}<br>${R.score}/100</div></div></div>

      <div class="kpis">${['critica', 'alta', 'media', 'baja'].map(sv => `<div class="kpi ${sv}"><b>${R.counts[sv]}</b>${SEV[sv]}</div>`).join('')}</div>
      <h2>Resumen</h2><div class="exec">${execSummary(R)}</div>
      <h2>Áreas revisadas</h2>
      <div class="rareas">${areas.map(a => `<div class="ra ra-${a.st}"><span>${a.ic}</span><b>${esc(a.short)}</b><small>${a.st === 'ok' ? '✓ ' : ''}${esc(a.txt)}</small></div>`).join('')}</div>

      ${groups.map(([sv, list]) => `<h2>Prioridad ${SEV[sv].toLowerCase()}</h2>
        ${list.map(f => `<div class="ri ${sv}"><h3><span class="rpill rp-${sv}">${SEV[sv]}</span><span>${gl(f.title)}</span></h3><p>${gl(f.client)}</p></div>`).join('')}`).join('')}

      ${oks.length ? `<h2>Lo que está bien</h2><ul class="okl">${oks.map(f => `<li>✅ ${gl(f.title)}</li>`).join('')}</ul>` : ''}

      ${R.perf ? `<h2>Velocidad y SEO</h2>${perfPanel(R, true)}` : ''}

      <h2>Recomendación</h2>
      <p style="font-size:14px">Corregir primero los puntos críticos y de prioridad alta, luego aplicar las mejoras restantes y repetir el análisis para confirmar que todo quedó resuelto. ${esc(st.offer || 'Podemos encargarnos de la corrección completa y entregar un nuevo informe al terminar.')}</p>

      <div class="disc"><b>Alcance y limitaciones.</b> Este informe se basa en una revisión externa y pasiva de la información que la página muestra públicamente (código, configuración, certificados, DNS y archivos accesibles). No se realizaron ataques, pruebas de contraseñas ni accesos a sistemas internos. Que no se detecten señales de malware no garantiza que el sitio esté limpio: algunas infecciones solo son visibles desde el servidor. Para una revisión completa se recomienda una auditoría interna con acceso autorizado.</div>
      <div class="rfoot"><div>Preparado por: <b>${esc(st.name || 'Tu nombre')}</b>${st.company ? ' · ' + esc(st.company) : ''}</div><div>${esc(st.contact || '')}</div></div>
    </article>`;
  document.getElementById('pdf').onclick = () => {
    const t = document.title; document.title = `Informe seguridad ${R.host} ${new Date(R.scannedAt).toISOString().slice(0, 10)}`;
    window.print(); setTimeout(() => document.title = t, 500);
  };
}

function openSettings() {
  const st = settings();
  const d = document.createElement('div'); d.className = 'modal';
  d.innerHTML = `<div class="card grid" style="width:min(460px,100%)"><h2>Datos que aparecen en el informe</h2>
    <div><label>Tu nombre</label><input type="text" id="sn" value="${esc(st.name || '')}"></div>
    <div><label>Empresa / marca (opcional)</label><input type="text" id="sc" value="${esc(st.company || '')}"></div>
    <div><label>Contacto (correo, WhatsApp, web)</label><input type="text" id="sk" value="${esc(st.contact || '')}"></div>
    <div><label>Frase de oferta al final del informe</label><textarea id="so" rows="3">${esc(st.offer || 'Podemos encargarnos de la corrección completa y entregar un nuevo informe al terminar.')}</textarea></div>
    <div class="row"><button class="btn" id="ss">Guardar</button><button class="btn ghost" id="sx">Cancelar</button></div></div>`;
  document.body.appendChild(d);
  d.onclick = (e) => { if (e.target === d) d.remove(); };
  d.querySelector('#sx').onclick = () => d.remove();
  d.querySelector('#ss').onclick = () => { saveSettings({ name: d.querySelector('#sn').value, company: d.querySelector('#sc').value, contact: d.querySelector('#sk').value, offer: d.querySelector('#so').value }); d.remove(); toast('Datos guardados'); route(); };
}

route();
