# Centinela: análisis de seguridad web

Pegas el link de una página y Centinela revisa de forma **pasiva** (sin atacar) lo que muestra públicamente. Después te entrega:

- **Panel admin:** lista de tareas por prioridad, con la evidencia, los pasos para arreglar cada cosa (código para Apache, Nginx y WordPress), una casilla para marcar lo arreglado y notas.
- **Informe para el cliente:** documento en lenguaje simple con nota de la A a la F, resumen, problemas por prioridad y lo que está bien. Se descarga como PDF.
- **Comparación:** si vuelves a analizar la misma página, te muestra qué se resolvió y qué es nuevo.
- **Análisis en vivo:** las 11 revisiones se ven avanzar una a una y los problemas aparecen a medida que se encuentran.
- **Soluciones según la plataforma:** detecta Next.js, Vercel, Netlify, Apache/cPanel, Nginx, IIS, Cloudflare, Wix, Shopify, etc. Entrega el código para esa plataforma y un "arreglo combinado" que resuelve varias fallas con un solo cambio.
- **Verificar correo al instante:** botón para volver a revisar SPF y DMARC sin repetir todo el análisis.

## Qué revisa

| Área | Revisiones |
|---|---|
| HTTPS | Sin HTTPS, falta redirección, certificado inválido, vencido o por vencer, acepta TLS 1.0/1.1, contenido mixto |
| Cabeceras | HSTS, CSP, clickjacking, nosniff, Referrer-Policy, Permissions-Policy, CORS peligroso, versión del servidor visible |
| Cookies | Secure, HttpOnly, SameSite |
| Malware | Mineros de cripto, iframes ocultos, JS ofuscado, spam SEO oculto, redirecciones a otros sitios, scripts cargados desde dominios muertos, PHP filtrado |
| Listas negras | Google Safe Browsing y VirusTotal (con API key) |
| Archivos expuestos | .env, .git, respaldos de wp-config, .htpasswd, sftp.json, respaldos .zip/.sql, phpinfo, logs, server-status, .DS_Store, listado de carpetas |
| Accesos | phpMyAdmin/Adminer públicos, login sin captcha, XML-RPC, usuarios visibles, formularios de contraseña sin HTTPS |
| WordPress | Versión del núcleo, plugins y tema desactualizados o retirados, readme visible |
| Software | PHP sin soporte, jQuery, Bootstrap o AngularJS vulnerables |
| Correo | SPF, DMARC |
| Subdominios | Secuestro de subdominios (GitHub Pages, Heroku, S3, Shopify y otros), CNAME colgantes, entornos de prueba públicos |

Cuando encuentra un archivo sensible expuesto, solo confirma que es accesible. **No descarga ni muestra su contenido.**

## Subirlo a Railway

1. Sube esta carpeta a un repositorio de GitHub (privado).
2. En Railway: **New Project → Deploy from GitHub repo** y elige el repositorio.
3. En **Variables** agrega:
   - `APP_PASSWORD`: la contraseña para entrar (obligatoria).
   - `NODE_ENV` = `production`
   - `SESSION_SECRET`: cualquier texto largo al azar.
   - Opcionales: `GSB_API_KEY` (Google Safe Browsing) y `VT_API_KEY` (VirusTotal). Las dos tienen plan gratis.
4. Para no perder el historial cuando Railway reinicie la app: **Settings → Volumes → New Volume** montado en `/app/data`.
5. En **Settings → Networking → Generate Domain** obtienes la dirección de tu herramienta.

## Usarlo en tu computador

```
npm install
APP_PASSWORD=tuclave npm start
```
Luego abre http://localhost:3000

## Seguridad de la propia herramienta

- Requiere contraseña y bloquea por 15 minutos después de 8 intentos fallidos.
- No permite analizar redes internas (protección SSRF).
- Solo hace peticiones normales, como un navegador. No prueba contraseñas ni inyecta código.

## Límites

- Un análisis externo no puede confirmar al 100 % que una web está libre de malware. Hay infecciones que solo se ven desde el servidor.
- Las pruebas activas (fuerza bruta, inyecciones, escaneo de puertos) no están incluidas. Solo se deben hacer con autorización escrita del dueño del sitio.
- Las páginas con protección anti-bots fuerte (algunos planes de Cloudflare) pueden bloquear parte del análisis.
