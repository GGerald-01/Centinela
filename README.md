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
| Recorrido del sitio | Hasta 40 páginas internas (prioriza contacto, carrito, pago, login): malware, spam, formularios y contenido mixto en todas |
| Claves en el código | Stripe, Mercado Pago, AWS, GitHub, OpenAI, SendGrid, Supabase service_role, claves privadas, Google (restricción), source maps |
| Fallas conocidas | WPScan (núcleo, plugins y tema de WordPress) y OSV (jQuery, Bootstrap, lodash y otras librerías) |
| Puertos | Shodan InternetDB (datos públicos, sin escanear): bases de datos, RDP, FTP, Docker, CVE probables |
| Listas de spam | Spamhaus DBL/ZEN, SURBL, SpamCop, PSBL (dominio, servidores de correo y web) |
| Dominio | Fecha de vencimiento (NIC Chile para .cl, RDAP para el resto) |
| Correo completo | MX y proveedor, DKIM (selectores comunes), MTA-STS, SPF sugerido según el proveedor |
| Privacidad | Política de privacidad, gestor de cookies, rastreadores (Meta, TikTok, Google, Hotjar…) |
| Velocidad y SEO | Google PageSpeed móvil (no afecta la nota de seguridad) y SEO básico de la portada |

Cuando encuentra un archivo sensible expuesto, solo confirma que es accesible. **No descarga ni muestra su contenido.**

## Subirlo a Railway

1. Sube esta carpeta a un repositorio de GitHub (privado).
2. En Railway: **New Project → Deploy from GitHub repo** y elige el repositorio.
3. En **Variables** agrega:
   - `APP_PASSWORD`: la contraseña para entrar (obligatoria).
   - `NODE_ENV` = `production`
   - `SESSION_SECRET`: cualquier texto largo al azar.
   - Opcionales (todas tienen plan gratis):
     - `GSB_API_KEY`: Google Safe Browsing (lista negra de Google).
     - `VT_API_KEY`: VirusTotal (antivirus).
     - `WPSCAN_API_TOKEN`: vulnerabilidades de WordPress, plugins y temas (25 consultas/día; se guardan 24 h). Cuenta en https://wpscan.com/register
     - `PAGESPEED_API_KEY`: velocidad y SEO de Google PageSpeed (sin clave, Google limita las consultas). Se crea en Google Cloud Console → APIs → PageSpeed Insights API → Credenciales.
     - `SPAMHAUS_DQS_KEY`: opcional. Sin ella no se consulta Spamhaus (sí SURBL, SpamCop y PSBL).
     - `CRAWL_MAX_PAGES`: cuántas páginas internas recorrer (40 por defecto).
4. Para no perder el historial cuando Railway reinicie la app: **Settings → Volumes → New Volume** montado en `/app/data`.
5. En **Settings → Networking → Generate Domain** obtienes la dirección de tu herramienta.

## Usarlo en tu computador (para sitios que bloquean servidores en la nube)

Algunos hostings chilenos ignoran las conexiones desde servidores en la nube o de fuera de Chile. Para esos sitios, use Centinela en su computador:

1. Instale Node.js (versión LTS) desde https://nodejs.org
2. En GitHub: **Code → Download ZIP** y descomprímalo.
3. Doble clic en `iniciar-windows.bat` (Windows) o `iniciar-mac.command` (Mac).
4. Se abre http://localhost:3000. La contraseña es `local`.

Para usar WPScan y PageSpeed en local, edite el archivo de inicio y pegue las claves en las líneas indicadas.

### Desde la terminal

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
