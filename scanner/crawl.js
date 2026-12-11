// Recorre páginas internas del sitio (mismo dominio) siguiendo enlaces
const { safeFetch, pool } = require('./net');
const { analyzePage, hostOf, sameSite } = require('./content');

const SKIP = /\.(jpe?g|png|gif|webp|svg|ico|pdf|zip|rar|7z|mp4|mp3|mov|avi|docx?|xlsx?|pptx?|css|js|json|xml|txt|woff2?|ttf|eot)(\?|$)/i;
const SKIP_PATH = /\/(wp-json|feed|wp-admin|xmlrpc|cdn-cgi|logout|salir|cerrar-sesion|wp-login)|[?&](add-to-cart|replytocom|action=|share=)/i;
// Prioriza páginas con más interés de seguridad
const PRIORITY = /contact|contacto|checkout|carrito|cart|pago|payment|login|ingresar|cuenta|account|registro|register|formulario|form|cotiza|reserva|booking|tienda|shop|producto/i;

async function crawl(startUrl, startHtml, root, { max = 40, insecure = false, onPage = () => {} } = {}) {
  const norm = (u) => { try { const x = new URL(u); x.hash = ''; if (x.pathname.length > 1) x.pathname = x.pathname.replace(/\/+$/, ''); return x.toString(); } catch { return null; } };
  const seen = new Set([norm(startUrl)]);
  const pages = [analyzePage(startHtml, startUrl, root, true)];
  let frontier = [...new Set(pages[0].links.map(norm).filter(Boolean))];
  let depth = 0;
  while (frontier.length && pages.length < max && depth < 3) {
    frontier = frontier.filter(u => !seen.has(u) && !SKIP.test(u) && !SKIP_PATH.test(u) && sameSite(hostOf(u) || '', root))
      .sort((a, b) => (PRIORITY.test(b) ? 1 : 0) - (PRIORITY.test(a) ? 1 : 0));
    const batch = frontier.slice(0, max - pages.length);
    batch.forEach(u => seen.add(u));
    const next = [];
    await pool(batch, 4, async (u) => {
      try {
        const r = await safeFetch(u, { timeout: 10000, maxBytes: 900_000, insecure });
        if (r.status !== 200 || !/text\/html/i.test(r.headers.get('content-type') || '')) return;
        const fin = norm(r.url); if (fin !== u && seen.has(fin) && fin !== norm(startUrl)) return;
        const p = analyzePage(r.body.toString('utf8'), r.url, root, false);
        pages.push(p); onPage(pages.length);
        next.push(...p.links.map(norm).filter(Boolean));
      } catch {}
    });
    frontier = [...new Set(next)];
    depth++;
  }
  return pages;
}

module.exports = { crawl };
