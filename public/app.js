// Centinela — interfaz
const $app = document.getElementById('app');
const SEV = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja', info: 'Info', ok: 'OK' };
const SEV_ORDER = ['critica', 'alta', 'media', 'baja', 'info', 'ok'];
const LOGO = '<svg viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="#10b981"/><path d="m11 16 3.5 3.5L21.5 12" stroke="#04120c" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>';
let pollTimer = null;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const md = (s) => {
  const parts = String(s || '').split(/```/);
  return parts.map((p, i) => i % 2 ? `<pre><code>${esc(p.replace(/^\w*\n/, ''))}</code></pre>` :
    esc(p).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/(https?:\/\/[^\s<)]+)/g, '<a href="$1" target="_blank" rel="noopener">$1</a>').replace(/\n/g, '<br>')).join('');
};
const fmtDate = (d) => new Date(d).toLocaleString('es-CL', { dateStyle: 'medium', timeStyle: 'short' });
const api = async (url, opts = {}) => {
  const r = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opts, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (r.status === 401 && !url.includes('login')) { location.hash = '#/login'; throw new Error('auth'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Error');
  return j;
};
const settings = () => { try { return JSON.parse(localStorage.getItem('centinela_settings') || '{}'); } catch { return {}; } };
const saveSettings = (s) => { try { localStorage.setItem('centinela_settings', JSON.stringify(s)); } catch {} };

function shell(inner) {
  return `<header class="top noprint"><div class="brand" data-go="#/">${LOGO}Centinela</div>
  <div class="row"><button class="btn ghost sm" data-act="settings">Datos del informe</button><button class="btn ghost sm" data-act="logout">Salir</button></div></header>
  <main class="wrap">${inner}</main>`;
}

// ---------- Router ----------
async function route() {
  clearTimeout(pollTimer);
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
    catch (er) { document.getElementById('le').textContent = er.message; }
  };
}

// ---------- Inicio ----------
async function viewHome() {
  $app.innerHTML = shell(`
  <div class="card"><h2>Nuevo análisis</h2>
    <p class="muted" style="margin-top:0">Revisión pasiva: solo consulta lo que la página muestra públicamente. No ataca ni prueba contraseñas.</p>
    <form id="nf" class="grid" style="grid-template-columns:2fr 1fr;align-items:end">
      <div><label>Dirección de la página</label><input type="text" id="url" placeholder="ejemplo.cl" required></div>
      <div><label>Cliente / empresa (opcional)</label><input type="text" id="client" placeholder="Nombre del cliente"></div>
      <div style="grid-column:1/-1"><label>Notas internas (opcional)</label><input type="text" id="notes" placeholder="Ej: contacto, presupuesto, qué pidió"></div>
      <div style="grid-column:1/-1" class="row"><button class="btn" id="go">Analizar página</button><span class="err" id="ne"></span></div>
    </form>
  </div>
  <div class="row spread" style="margin:26px 0 10px"><h2 style="margin:0">Historial</h2><input type="text" id="q" placeholder="Buscar…" style="max-width:240px"></div>
  <div class="hist" id="hist"><p class="muted">Cargando…</p></div>`);
  document.getElementById('nf').onsubmit = async (e) => {
    e.preventDefault(); const b = document.getElementById('go'); b.disabled = true;
    try {
      const r = await api('/api/scans', { method: 'POST', body: { url: document.getElementById('url').value, client: document.getElementById('client').value, notes: document.getElementById('notes').value } });
      location.hash = `#/scan/${r.id}`;
    } catch (er) { document.getElementById('ne').textContent = er.message; b.disabled = false; }
  };
  const items = await api('/api/scans');
  const render = (q = '') => {
    const list = items.filter(i => (i.target + ' ' + (i.client || '')).toLowerCase().includes(q.toLowerCase()));
    document.getElementById('hist').innerHTML = list.length ? list.map(i => `
      <div class="hitem" data-go="#/scan/${i.id}">
        <div class="grade g-${i.grade || 'x'}">${i.grade || (i.status === 'error' ? '!' : '…')}</div>
        <div style="flex:1;min-width:0"><div style="font-weight:600;overflow:hidden;text-overflow:ellipsis">${esc(i.target)}</div>
          <div class="meta">${i.client ? esc(i.client) + ' · ' : ''}${fmtDate(i.createdAt)}${i.status === 'error' ? ' · Error' : i.status !== 'done' ? ' · Analizando…' : ''}</div></div>
        ${i.counts ? `<div class="counts">${['critica', 'alta', 'media', 'baja'].filter(s => i.counts[s]).map(s => `<span class="pill s-${s}">${i.counts[s]} ${SEV[s]}</span>`).join('')}</div>
        <div class="meta" style="min-width:88px;text-align:right">${i.fixed}/${i.toFix} arreglados</div>` : ''}
      </div>`).join('') : '<p class="muted">Todavía no hay análisis.</p>';
  };
  render();
  document.getElementById('q').oninput = (e) => render(e.target.value);
}

// ---------- Análisis ----------
async function viewScan(id, tab) {
  let s;
  try { s = await api(`/api/scans/${id}`); } catch (e) { $app.innerHTML = shell(`<p>${esc(e.message)}</p>`); return; }
  if (s.status === 'queued' || s.status === 'running') {
    $app.innerHTML = shell(`<div class="card"><h2>Analizando ${esc(s.target)}</h2><p class="muted" style="margin:0">Suele tardar entre 30 segundos y 2 minutos.</p>
      <ul class="progress">${s.progress.map(p => `<li>${esc(p)}</li>`).join('')}</ul></div>`);
    pollTimer = setTimeout(() => viewScan(id, tab), 1500); return;
  }
  if (s.status === 'error') {
    $app.innerHTML = shell(`<div class="card"><h2>No se pudo analizar ${esc(s.target)}</h2><p class="err">${esc(s.error)}</p>
      <div class="row"><button class="btn" id="retry">Reintentar</button><button class="btn danger" id="del">Eliminar</button></div></div>`);
    document.getElementById('retry').onclick = () => rescan(s);
    document.getElementById('del').onclick = () => del(s);
    return;
  }
  const R = s.result;
  const actionable = R.findings.filter(f => !['ok', 'info'].includes(f.sev));
  const fixed = actionable.filter(f => s.checklist[f.key]).length;
  $app.innerHTML = shell(`
    <div class="card noprint"><div class="sum">
      <div class="grade big g-${R.grade}">${R.grade}</div>
      <div><div class="row spread"><div><h2 style="margin:0">${esc(R.host)}</h2>
        <div class="meta">${s.client ? esc(s.client) + ' · ' : ''}${fmtDate(R.scannedAt)} · ${Math.round(R.durationMs / 1000)} s · Puntaje ${R.score}/100</div></div>
        <div class="row"><button class="btn ghost sm" id="rescan">Volver a analizar</button><button class="btn danger sm" id="del">Eliminar</button></div></div>
        <div class="counts" style="margin-top:10px">${['critica', 'alta', 'media', 'baja'].map(sv => `<span class="pill s-${sv}">${R.counts[sv]} ${SEV[sv]}</span>`).join('')}</div>
        <div id="diff"></div>
      </div></div></div>
    <div class="tabs noprint"><button class="tab ${tab === 'admin' ? 'on' : ''}" data-go="#/scan/${id}/admin">Panel admin · qué arreglar</button>
      <button class="tab ${tab === 'cliente' ? 'on' : ''}" data-go="#/scan/${id}/cliente">Informe para el cliente</button></div>
    <div id="body"></div>`);
  document.getElementById('rescan').onclick = () => rescan(s);
  document.getElementById('del').onclick = () => del(s);
  compare(s);
  if (tab === 'cliente') renderClient(s); else renderAdmin(s, actionable, fixed);
}

async function rescan(s) { const r = await api('/api/scans', { method: 'POST', body: { url: s.target, client: s.client, notes: s.notes } }); location.hash = `#/scan/${r.id}`; }
async function del(s) { if (!confirm('¿Eliminar este análisis?')) return; await api(`/api/scans/${s.id}`, { method: 'DELETE' }); location.hash = '#/'; }

async function compare(s) {
  try {
    const list = await api('/api/scans');
    const prev = list.find(i => i.id !== s.id && i.status === 'done' && i.target.replace(/^https?:\/\//, '').replace(/\/$/, '') === s.target.replace(/^https?:\/\//, '').replace(/\/$/, '') && i.createdAt < s.createdAt);
    if (!prev) return;
    const p = await api(`/api/scans/${prev.id}`);
    const act = (r) => new Set(r.findings.filter(f => !['ok', 'info'].includes(f.sev)).map(f => f.id));
    const a = act(p.result), b = act(s.result);
    const solved = [...a].filter(x => !b.has(x)), nuevos = [...b].filter(x => !a.has(x));
    const el = document.getElementById('diff'); if (!el) return;
    el.innerHTML = `<div class="diff">Comparado con el análisis del ${fmtDate(p.createdAt)} (nota ${p.result.grade}): <b style="color:var(--ok)">${solved.length} resueltos</b> · <b style="color:var(--alta)">${nuevos.length} nuevos</b>
      ${solved.length ? `<div class="meta">Resueltos: ${solved.map(x => esc(p.result.findings.find(f => f.id === x).title)).join(' · ')}</div>` : ''}
      ${nuevos.length ? `<div class="meta">Nuevos: ${nuevos.map(x => esc(s.result.findings.find(f => f.id === x).title)).join(' · ')}</div>` : ''}</div>`;
  } catch {}
}

// ---------- Panel admin ----------
function renderAdmin(s, actionable, fixed) {
  const R = s.result; const body = document.getElementById('body');
  let showDone = true, showInfo = false;
  const effort = { bajo: 'Esfuerzo bajo', medio: 'Esfuerzo medio', alto: 'Esfuerzo alto' };
  const draw = () => {
    const done = actionable.filter(f => s.checklist[f.key]).length;
    const list = R.findings.filter(f => (showInfo || !['ok', 'info'].includes(f.sev)) && (showDone || !s.checklist[f.key]));
    body.innerHTML = `
      <div class="card" style="margin-bottom:14px"><div class="row spread"><b>Progreso de reparación</b><span class="muted">${done} de ${actionable.length} tareas</span></div>
        <div class="bar" style="margin-top:8px"><i style="width:${actionable.length ? done / actionable.length * 100 : 100}%"></i></div></div>
      <div class="toolbar">
        <button class="btn ghost sm" id="tDone">${showDone ? 'Ocultar' : 'Mostrar'} arreglados</button>
        <button class="btn ghost sm" id="tInfo">${showInfo ? 'Ocultar' : 'Mostrar'} info y aprobados</button>
        <button class="btn ghost sm" id="copy">Copiar lista de tareas</button>
      </div>
      ${list.length ? list.map(f => {
        const can = !['ok', 'info'].includes(f.sev); const isDone = !!s.checklist[f.key];
        return `<div class="fx ${f.sev} ${isDone ? 'done' : ''}">
          <div class="fxh">${can ? `<input type="checkbox" data-k="${f.key}" ${isDone ? 'checked' : ''} title="Marcar como arreglado">` : ''}
            <div style="flex:1"><div class="row" style="gap:8px"><span class="pill s-${f.sev}">${SEV[f.sev]}</span><span class="fxt">${esc(f.title)}</span></div>
            <div class="meta">${esc(f.cat)}${f.effort ? ' · ' + effort[f.effort] : ''}</div></div></div>
          ${f.evidence?.length ? `<div class="ev">${f.evidence.map(e => `<div>${esc(e)}</div>`).join('')}</div>` : ''}
          ${can && f.fix ? `<details ${['critica', 'alta'].includes(f.sev) && !isDone ? 'open' : ''}><summary>Cómo arreglarlo</summary><div class="fix">${md(f.fix)}</div></details>` : ''}
          ${can ? `<details><summary>Qué le dice al cliente</summary><div class="fix muted">${esc(f.client)}</div></details>
          <textarea class="note" data-n="${f.key}" placeholder="Notas (qué hiciste, cuánto cobrar, pendiente…)">${esc(s.adminNotes?.[f.key] || '')}</textarea>` : ''}
        </div>`;
      }).join('') : '<div class="card muted">Nada pendiente en esta vista. 🎉</div>'}`;
    body.querySelectorAll('input[data-k]').forEach(cb => cb.onchange = async () => {
      s.checklist[cb.dataset.k] = cb.checked; await api(`/api/scans/${s.id}`, { method: 'PATCH', body: { checklist: { [cb.dataset.k]: cb.checked } } }); draw();
    });
    body.querySelectorAll('textarea[data-n]').forEach(t => t.onchange = () => {
      s.adminNotes = s.adminNotes || {}; s.adminNotes[t.dataset.n] = t.value;
      api(`/api/scans/${s.id}`, { method: 'PATCH', body: { adminNotes: { [t.dataset.n]: t.value } } });
    });
    document.getElementById('tDone').onclick = () => { showDone = !showDone; draw(); };
    document.getElementById('tInfo').onclick = () => { showInfo = !showInfo; draw(); };
    document.getElementById('copy').onclick = async (e) => {
      const txt = `Tareas de seguridad — ${R.host} (${fmtDate(R.scannedAt)})\n\n` + actionable.map(f => `[${s.checklist[f.key] ? 'x' : ' '}] (${SEV[f.sev]}) ${f.title}${f.evidence?.length ? '\n    ' + f.evidence.slice(0, 5).join('\n    ') : ''}`).join('\n');
      try { await navigator.clipboard.writeText(txt); e.target.textContent = '¡Copiado!'; } catch { prompt('Copia la lista:', txt); }
    };
  };
  draw();
}

// ---------- Informe cliente ----------
function execSummary(R) {
  const c = R.counts; const parts = [];
  const tot = c.critica + c.alta + c.media + c.baja;
  if (!tot) return `El análisis no encontró problemas de seguridad relevantes en ${R.host}. La página cumple con las buenas prácticas revisadas. Se recomienda repetir esta revisión periódicamente.`;
  parts.push(`El análisis de <b>${esc(R.host)}</b> encontró <b>${tot} punto${tot > 1 ? 's' : ''} a mejorar</b>.`);
  if (c.critica) parts.push(`<b>${c.critica} ${c.critica > 1 ? 'son críticos' : 'es crítico'}</b> y ${c.critica > 1 ? 'requieren' : 'requiere'} atención inmediata: ${c.critica > 1 ? 'exponen' : 'expone'} la página a un riesgo alto de hackeo, robo de datos o daño a la reputación.`);
  if (c.alta) parts.push(`${c.alta} de prioridad alta ${c.alta > 1 ? 'deberían' : 'debería'} corregirse en los próximos días.`);
  if (c.media + c.baja) parts.push(`Los ${c.media + c.baja} restantes son mejoras de protección recomendadas.`);
  const top = R.findings.filter(f => ['critica', 'alta'].includes(f.sev)).slice(0, 3).map(f => esc(f.title));
  if (top.length) parts.push(`Lo más urgente: ${top.join('; ')}.`);
  parts.push('La mayoría de estos problemas se pueden resolver en poco tiempo y sin rediseñar la página.');
  return parts.join(' ');
}

function renderClient(s) {
  const R = s.result; const st = settings(); const body = document.getElementById('body');
  const groups = ['critica', 'alta', 'media', 'baja'].map(sv => [sv, R.findings.filter(f => f.sev === sv)]).filter(([, l]) => l.length);
  const oks = R.findings.filter(f => f.sev === 'ok');
  const gradeTxt = { A: 'Muy bien protegida', B: 'Buena, con mejoras menores', C: 'Protección regular', D: 'Protección débil', F: 'En riesgo' }[R.grade];
  body.innerHTML = `
    <div class="toolbar noprint"><button class="btn" id="pdf">Descargar PDF / imprimir</button>
      <span class="muted" style="align-self:center;font-size:13px">En el diálogo de impresión elige "Guardar como PDF".</span></div>
    <article class="report">
      <div class="rhead"><div>
        <div class="rbrand">${LOGO.replace('<svg', '<svg width="18" height="18"')} Informe de seguridad web</div>
        <h1>${esc(R.host)}</h1>
        <div class="rmeta">${s.client ? `Cliente: <b>${esc(s.client)}</b><br>` : ''}Fecha del análisis: ${fmtDate(R.scannedAt)}<br>Tipo: revisión externa no invasiva</div>
      </div>
      <div class="rgrade"><div class="grade g-${R.grade}">${R.grade}</div><div style="font-size:12px;color:#475569;max-width:120px">${gradeTxt}<br>${R.score}/100</div></div></div>

      <div class="kpis">${['critica', 'alta', 'media', 'baja'].map(sv => `<div class="kpi ${sv}"><b>${R.counts[sv]}</b>${SEV[sv]}</div>`).join('')}</div>
      <h2>Resumen</h2><div class="exec">${execSummary(R)}</div>

      ${groups.map(([sv, list]) => `<h2>Prioridad ${SEV[sv].toLowerCase()}</h2>
        ${list.map(f => `<div class="ri ${sv}"><h3><span class="rpill rp-${sv}">${SEV[sv]}</span>${esc(f.title)}</h3><p>${esc(f.client)}</p></div>`).join('')}`).join('')}

      ${oks.length ? `<h2>Lo que está bien</h2><ul class="okl">${oks.map(f => `<li>✅ ${esc(f.title)}</li>`).join('')}</ul>` : ''}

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
  const d = document.createElement('div');
  d.style.cssText = 'position:fixed;inset:0;background:#000a;display:grid;place-items:center;z-index:50;padding:16px';
  d.innerHTML = `<div class="card grid" style="width:min(460px,100%)"><h2>Datos que aparecen en el informe</h2>
    <div><label>Tu nombre</label><input type="text" id="sn" value="${esc(st.name || '')}"></div>
    <div><label>Empresa / marca (opcional)</label><input type="text" id="sc" value="${esc(st.company || '')}"></div>
    <div><label>Contacto (correo, WhatsApp, web)</label><input type="text" id="sk" value="${esc(st.contact || '')}"></div>
    <div><label>Frase de oferta al final del informe</label><textarea id="so" rows="3">${esc(st.offer || 'Podemos encargarnos de la corrección completa y entregar un nuevo informe al terminar.')}</textarea></div>
    <div class="row"><button class="btn" id="ss">Guardar</button><button class="btn ghost" id="sx">Cancelar</button></div></div>`;
  document.body.appendChild(d);
  d.querySelector('#sx').onclick = () => d.remove();
  d.querySelector('#ss').onclick = () => { saveSettings({ name: d.querySelector('#sn').value, company: d.querySelector('#sc').value, contact: d.querySelector('#sk').value, offer: d.querySelector('#so').value }); d.remove(); route(); };
}

route();
