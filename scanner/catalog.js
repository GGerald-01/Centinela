// Catálogo de hallazgos: texto para el cliente (lenguaje simple) y para el admin (cómo arreglarlo).
// sev: critica | alta | media | baja | info | ok

const C = {
  https: 'Conexión segura (HTTPS)',
  headers: 'Cabeceras de seguridad',
  cookies: 'Cookies y sesiones',
  malware: 'Malware y código sospechoso',
  blacklist: 'Listas negras',
  files: 'Archivos expuestos',
  access: 'Accesos y logins',
  cms: 'WordPress / CMS',
  outdated: 'Software desactualizado',
  email: 'Correo y dominio',
  subdomains: 'Subdominios',
  info: 'Información general',
  secrets: 'Claves y código expuesto',
  ports: 'Puertos y servicios',
  privacy: 'Privacidad y datos personales',
};

const catalog = {
  // ---------- HTTPS ----------
  no_https: {
    cat: C.https, sev: 'critica', effort: 'bajo',
    title: 'La página no tiene HTTPS',
    client: 'Todo lo que los visitantes escriben (formularios, contraseñas, datos de contacto) viaja sin cifrar y puede ser leído o modificado por terceros. Además, Chrome marca la página como "No segura" y Google la posiciona peor.',
    fix: 'Instalar un certificado SSL gratuito con Let\'s Encrypt (en cPanel: "SSL/TLS Status" → AutoSSL; en servidores propios: `certbot --nginx -d dominio.cl -d www.dominio.cl`). Luego forzar la redirección de HTTP a HTTPS.',
  },
  http_no_redirect: {
    cat: C.https, sev: 'alta', effort: 'bajo',
    title: 'La versión sin HTTPS no redirige a la segura',
    client: 'Si alguien entra escribiendo la dirección sin "https", navega en la versión insegura sin darse cuenta.',
    fix: 'Apache (.htaccess):\n```\nRewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]\n```\nNginx:\n```\nserver { listen 80; server_name dominio.cl www.dominio.cl; return 301 https://$host$request_uri; }\n```\nWordPress: asegurar que "Dirección de WordPress" y "Dirección del sitio" usen https://.',
  },
  cert_invalid: {
    cat: C.https, sev: 'alta', effort: 'bajo',
    title: 'El certificado SSL no es válido',
    client: 'Los navegadores muestran una pantalla de advertencia antes de entrar. La mayoría de los visitantes se va, y la conexión no es confiable.',
    fix: 'Revisar el error indicado en la evidencia. Casos típicos: certificado autofirmado (reemplazar por Let\'s Encrypt), dominio que no coincide (incluir www y sin www en el certificado), o cadena incompleta (instalar el certificado intermedio / usar fullchain.pem).',
  },
  cert_expired: {
    cat: C.https, sev: 'critica', effort: 'bajo',
    title: 'El certificado SSL está vencido',
    client: 'La página muestra un error de seguridad a todos los visitantes.',
    fix: 'Renovar el certificado de inmediato (`certbot renew` o AutoSSL en cPanel) y dejar la renovación automática activada (cron/timer de certbot).',
  },
  cert_expiring: {
    cat: C.https, sev: 'media', effort: 'bajo',
    title: 'El certificado SSL vence pronto',
    client: 'Si no se renueva a tiempo, la página empezará a mostrar errores de seguridad.',
    fix: 'Verificar que la renovación automática funcione: `certbot renew --dry-run`. En cPanel, revisar que AutoSSL esté activo para el dominio.',
  },
  tls_old: {
    cat: C.https, sev: 'media', effort: 'bajo',
    title: 'El servidor acepta versiones antiguas de cifrado (TLS 1.0/1.1)',
    client: 'Permite conexiones con un cifrado antiguo que tiene debilidades conocidas.',
    fix: 'Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`\nApache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`\nEn hosting compartido o Cloudflare: SSL/TLS → Edge Certificates → Minimum TLS Version = 1.2.',
  },
  https_ok: { cat: C.https, sev: 'ok', title: 'HTTPS activo con certificado válido' },

  // ---------- HEADERS ----------
  no_hsts: {
    cat: C.headers, sev: 'media', effort: 'bajo',
    title: 'Falta la cabecera HSTS',
    client: 'Sin esta protección, un atacante en la misma red (por ejemplo, un WiFi público) puede forzar a un visitante a usar la versión insegura de la página.',
    fix: 'Agregar: `Strict-Transport-Security: max-age=31536000; includeSubDomains`\nApache: `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"`\nNginx: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`\nActivarla solo cuando HTTPS funcione en todos los subdominios.',
  },
  no_csp: {
    cat: C.headers, sev: 'media', effort: 'medio',
    title: 'Falta la política de contenido (CSP)',
    client: 'La CSP limita qué código puede ejecutarse en la página. Sin ella, si alguien logra inyectar un script malicioso, se ejecuta sin restricciones.',
    fix: 'Empezar en modo reporte para no romper nada:\n`Content-Security-Policy-Report-Only: default-src \'self\'; script-src \'self\' https://www.googletagmanager.com; img-src \'self\' data: https:; style-src \'self\' \'unsafe-inline\'`\nRevisar la consola del navegador, agregar los dominios legítimos y luego pasar a `Content-Security-Policy`. Como mínimo rápido: `Content-Security-Policy: frame-ancestors \'self\'; upgrade-insecure-requests`.',
  },
  no_xfo: {
    cat: C.headers, sev: 'media', effort: 'bajo',
    title: 'La página se puede incrustar en otros sitios (clickjacking)',
    client: 'Un sitio falso podría mostrar esta página dentro de un marco invisible y engañar a los usuarios para que hagan clic donde no quieren.',
    fix: 'Agregar `X-Frame-Options: SAMEORIGIN` o en la CSP `frame-ancestors \'self\'`.\nApache: `Header always set X-Frame-Options "SAMEORIGIN"`\nNginx: `add_header X-Frame-Options "SAMEORIGIN" always;`',
  },
  no_xcto: {
    cat: C.headers, sev: 'baja', effort: 'bajo',
    title: 'Falta X-Content-Type-Options',
    client: 'Protección menor que evita que el navegador interprete archivos de forma peligrosa.',
    fix: '`X-Content-Type-Options: nosniff`\nApache: `Header always set X-Content-Type-Options "nosniff"`',
  },
  no_referrer: {
    cat: C.headers, sev: 'baja', effort: 'bajo',
    title: 'Falta Referrer-Policy',
    client: 'Las direcciones internas de la página (que pueden incluir datos) se envían completas a otros sitios cuando el usuario hace clic en un enlace externo.',
    fix: '`Referrer-Policy: strict-origin-when-cross-origin`',
  },
  no_permissions: {
    cat: C.headers, sev: 'baja', effort: 'bajo',
    title: 'Falta Permissions-Policy',
    client: 'No se restringe el acceso a cámara, micrófono o ubicación desde código de terceros.',
    fix: '`Permissions-Policy: camera=(), microphone=(), geolocation=()` (ajustar si la página usa alguno).',
  },
  server_disclosure: {
    cat: C.headers, sev: 'baja', effort: 'bajo',
    title: 'El servidor revela su software y versión',
    client: 'Le facilita a un atacante saber qué fallas conocidas probar.',
    fix: 'Apache: `ServerTokens Prod` y `ServerSignature Off`.\nNginx: `server_tokens off;`\nPHP: en php.ini `expose_php = Off` (quita X-Powered-By).\nNext.js: `poweredByHeader: false` en next.config.js.\nExpress: `app.disable(\'x-powered-by\')`.',
  },
  php_eol: {
    cat: C.outdated, sev: 'alta', effort: 'medio',
    title: 'Versión de PHP sin soporte de seguridad',
    client: 'El lenguaje con que funciona la página ya no recibe parches. Las fallas nuevas que se descubran no se van a corregir.',
    fix: 'Actualizar a PHP 8.3 o 8.4 desde el panel del hosting (cPanel → "Select PHP Version" / "MultiPHP Manager"). Antes, probar en un entorno de staging y actualizar plugins/tema para compatibilidad.',
  },
  cors_wildcard_creds: {
    cat: C.headers, sev: 'alta', effort: 'bajo',
    title: 'CORS permite que cualquier sitio lea datos con credenciales',
    client: 'Otro sitio web podría leer información de los usuarios conectados.',
    fix: 'No combinar `Access-Control-Allow-Origin: *` con `Access-Control-Allow-Credentials: true`. Definir una lista blanca de orígenes permitidos.',
  },
  headers_ok: { cat: C.headers, sev: 'ok', title: 'Cabeceras de seguridad principales presentes' },

  // ---------- COOKIES ----------
  cookie_no_secure: {
    cat: C.cookies, sev: 'media', effort: 'bajo',
    title: 'Cookies sin el atributo Secure',
    client: 'Estas cookies pueden enviarse por conexiones no cifradas y ser robadas.',
    fix: 'Agregar `Secure` a todas las cookies. PHP: `session.cookie_secure = 1` en php.ini. En apps: configurar la opción secure del framework.',
  },
  cookie_no_httponly: {
    cat: C.cookies, sev: 'media', effort: 'bajo',
    title: 'Cookies de sesión accesibles desde JavaScript',
    client: 'Si se inyecta un script malicioso, podría robar la sesión de un usuario y entrar a su cuenta.',
    fix: 'Agregar `HttpOnly` a cookies de sesión. PHP: `session.cookie_httponly = 1`.',
  },
  cookie_no_samesite: {
    cat: C.cookies, sev: 'baja', effort: 'bajo',
    title: 'Cookies sin SameSite',
    client: 'Protección menor contra ataques que hacen acciones a nombre del usuario desde otros sitios.',
    fix: 'Agregar `SameSite=Lax` (o Strict). PHP: `session.cookie_samesite = "Lax"`.',
  },

  // ---------- MALWARE ----------
  cryptominer: {
    cat: C.malware, sev: 'critica', effort: 'alto',
    title: 'Se detectó un posible minero de criptomonedas',
    client: 'La página parece usar el computador de los visitantes para minar criptomonedas sin su permiso. Es una señal fuerte de que la web fue hackeada.',
    fix: '1) Respaldar y poner el sitio en mantenimiento. 2) Buscar el script en archivos y base de datos (`grep -rn "coinhive\\|cryptoloot\\|miner" .` y en wp_options/wp_posts). 3) Reinstalar núcleo, tema y plugins desde fuentes oficiales. 4) Cambiar TODAS las contraseñas (hosting, FTP, base de datos, admins) y las claves de wp-config. 5) Solicitar revisión en Google Search Console si quedó en lista negra.',
  },
  hidden_iframe: {
    cat: C.malware, sev: 'alta', effort: 'medio',
    title: 'Hay iframes ocultos que cargan otros sitios',
    client: 'Se encontraron marcos invisibles que cargan páginas externas. Es una técnica común de webs hackeadas para distribuir malware o publicidad fraudulenta.',
    fix: 'Identificar el origen del iframe (evidencia). Buscarlo en el tema (header.php/footer.php), en widgets y en la base de datos (`SELECT * FROM wp_posts WHERE post_content LIKE \'%<iframe%\'`). Si no fue puesto a propósito, tratar el sitio como comprometido: limpiar, reinstalar desde fuente oficial y cambiar contraseñas.',
  },
  obfuscated_js: {
    cat: C.malware, sev: 'media', effort: 'medio',
    title: 'Código JavaScript ofuscado en la página',
    client: 'Hay código escrito de forma que no se puede leer. A veces es legítimo, pero también es la forma típica en que se esconde código malicioso. Requiere revisión.',
    fix: 'Revisar los fragmentos de la evidencia. Si no pertenecen a un servicio conocido (Google, Meta, chat, etc.), buscar el patrón en archivos (`grep -rn "eval(atob\\|eval(function(p,a,c,k,e" wp-content/`) y en la base de datos. Comparar los archivos del tema/plugins con las versiones oficiales.',
  },
  seo_spam: {
    cat: C.malware, sev: 'alta', effort: 'medio',
    title: 'Enlaces de spam ocultos (posible hackeo SEO)',
    client: 'La página contiene enlaces escondidos a sitios de apuestas, farmacia u otros. Los atacantes los ponen para aprovechar la reputación de la web; Google puede castigarla.',
    fix: 'Buscar los dominios de la evidencia en archivos del tema y base de datos (`wp_posts`, `wp_options`). Revisar usuarios admin desconocidos. Limpiar, actualizar todo y cambiar contraseñas. Luego pedir reindexación en Google Search Console.',
  },
  external_redirect: {
    cat: C.malware, sev: 'media', effort: 'medio',
    title: 'Redirección automática a otro dominio',
    client: 'La página contiene código que envía al visitante a otro sitio automáticamente. Si no es intencional, es una señal de hackeo.',
    fix: 'Verificar si la redirección es legítima. Si no, buscar el código (meta refresh / window.location) en tema, plugins, .htaccess y base de datos.',
  },
  php_leak: {
    cat: C.malware, sev: 'media', effort: 'bajo',
    title: 'Código PHP visible en la página',
    client: 'Se ve código interno del servidor en la página. Puede revelar información o indicar una configuración rota.',
    fix: 'Revisar por qué el servidor no está interpretando ese código (archivo con extensión incorrecta o PHP mal configurado). Quitarlo de la salida.',
  },
  dead_script_domain: {
    cat: C.malware, sev: 'alta', effort: 'bajo',
    title: 'La página carga scripts desde dominios que ya no existen',
    client: 'Si alguien compra ese dominio abandonado, puede meter código malicioso en esta página sin tocarla.',
    fix: 'Eliminar las referencias a esos dominios (evidencia) del tema, plugins o base de datos. Si el servicio cambió de dirección, actualizarla.',
  },
  malware_ok: { cat: C.malware, sev: 'ok', title: 'No se detectaron señales de malware en el código público' },

  // ---------- BLACKLIST ----------
  gsb_listed: {
    cat: C.blacklist, sev: 'critica', effort: 'alto',
    title: 'La página está en la lista negra de Google',
    client: 'Chrome, Firefox y Safari muestran una pantalla roja de "sitio peligroso" a los visitantes. Casi todo el tráfico se pierde.',
    fix: 'Limpiar el sitio por completo y luego solicitar revisión en Google Search Console → Seguridad y acciones manuales → Problemas de seguridad → "Solicitar revisión".',
  },
  vt_listed: {
    cat: C.blacklist, sev: 'alta', effort: 'alto',
    title: 'Motores antivirus marcan el dominio como malicioso',
    client: 'Algunos antivirus bloquean la página o la marcan como peligrosa.',
    fix: 'Revisar el detalle en virustotal.com, limpiar el sitio y pedir la eliminación a cada motor (cada uno tiene formulario de "false positive / delisting").',
  },
  blacklist_unchecked: {
    cat: C.blacklist, sev: 'info',
    title: 'Listas negras no verificadas',
    client: 'No se consultaron listas negras en este análisis.',
    fix: 'Configurar las variables GSB_API_KEY (Google Safe Browsing) y/o VT_API_KEY (VirusTotal) en el servidor de la herramienta. Ambas tienen plan gratuito.',
  },
  blacklist_ok: { cat: C.blacklist, sev: 'ok', title: 'No aparece en las listas negras consultadas' },

  // ---------- FILES ----------
  exposed_env: {
    cat: C.files, sev: 'critica', effort: 'bajo',
    title: 'Archivo .env público (contraseñas y claves expuestas)',
    client: 'Un archivo con contraseñas de la base de datos, claves de correo o de pagos puede ser descargado por cualquiera. Es una de las fallas más graves posibles.',
    fix: '1) Bloquear el acceso YA (Apache: `<Files ".env">Require all denied</Files>`; Nginx: `location ~ /\\.(?!well-known) { deny all; }`). 2) Mover el archivo fuera de la carpeta pública. 3) Cambiar TODAS las claves que contiene: asumir que ya fueron robadas.',
  },
  exposed_git: {
    cat: C.files, sev: 'critica', effort: 'bajo',
    title: 'Repositorio Git expuesto (/.git)',
    client: 'Se puede descargar todo el código fuente de la página, incluyendo a veces contraseñas que quedaron guardadas en el historial.',
    fix: 'Bloquear `/.git` (Nginx: `location ~ /\\.git { deny all; }`; Apache: `RedirectMatch 404 /\\.git`). Mejor: no desplegar la carpeta .git al servidor. Revisar el historial por claves y rotarlas.',
  },
  exposed_wpconfig: {
    cat: C.files, sev: 'critica', effort: 'bajo',
    title: 'Respaldo de wp-config expuesto',
    client: 'Una copia del archivo de configuración con la contraseña de la base de datos se puede descargar.',
    fix: 'Borrar el archivo de respaldo del servidor, cambiar la contraseña de la base de datos y regenerar las claves AUTH/SALT (https://api.wordpress.org/secret-key/1.1/salt/).',
  },
  exposed_htpasswd: {
    cat: C.files, sev: 'critica', effort: 'bajo',
    title: 'Archivo .htpasswd público',
    client: 'Se pueden descargar usuarios y contraseñas cifradas del servidor.',
    fix: 'Mover el archivo fuera de la carpeta pública, bloquear archivos que empiecen con punto y cambiar esas contraseñas.',
  },
  exposed_sftp: {
    cat: C.files, sev: 'critica', effort: 'bajo',
    title: 'Configuración de FTP/SFTP del editor expuesta',
    client: 'Un archivo de configuración del programador con datos de acceso al servidor quedó público.',
    fix: 'Borrar la carpeta `.vscode` del servidor, cambiar la contraseña FTP/SFTP y bloquear carpetas que empiecen con punto.',
  },
  exposed_backup: {
    cat: C.files, sev: 'alta', effort: 'bajo',
    title: 'Respaldo del sitio o base de datos descargable',
    client: 'Un respaldo completo (que puede incluir datos de clientes y contraseñas) está disponible para cualquiera.',
    fix: 'Borrar los respaldos de la carpeta pública y guardarlos fuera del servidor web (o en almacenamiento privado). Si contenía datos personales, evaluar la obligación de informar la filtración.',
  },
  exposed_phpinfo: {
    cat: C.files, sev: 'alta', effort: 'bajo',
    title: 'Página phpinfo() pública',
    client: 'Expone la configuración interna completa del servidor, útil para planificar un ataque.',
    fix: 'Borrar el archivo (phpinfo.php / info.php) del servidor.',
  },
  exposed_log: {
    cat: C.files, sev: 'alta', effort: 'bajo',
    title: 'Registros de errores públicos',
    client: 'Los archivos de errores revelan rutas internas, nombres de usuario y a veces datos sensibles.',
    fix: 'Borrar el log público. En WordPress, en wp-config.php: `define(\'WP_DEBUG_LOG\', \'/ruta/fuera/de/public_html/debug.log\');` o `WP_DEBUG` en false en producción.',
  },
  exposed_server_status: {
    cat: C.files, sev: 'media', effort: 'bajo',
    title: 'Estado del servidor Apache público (/server-status)',
    client: 'Muestra en tiempo real quién visita la web y qué páginas, incluidas direcciones internas.',
    fix: 'Restringir en la configuración de Apache: `<Location /server-status> Require local </Location>`.',
  },
  exposed_dsstore: {
    cat: C.files, sev: 'baja', effort: 'bajo',
    title: 'Archivo .DS_Store público',
    client: 'Revela nombres de archivos y carpetas del servidor.',
    fix: 'Borrar los .DS_Store y bloquear archivos que empiecen con punto.',
  },
  dir_listing: {
    cat: C.files, sev: 'media', effort: 'bajo',
    title: 'Listado de carpetas activado',
    client: 'Cualquiera puede ver y descargar la lista completa de archivos de ciertas carpetas.',
    fix: 'Apache (.htaccess): `Options -Indexes`. Nginx: `autoindex off;`. También sirve poner un index.php vacío en la carpeta.',
  },
  files_ok: { cat: C.files, sev: 'ok', title: 'No se encontraron archivos sensibles expuestos' },

  // ---------- ACCESS ----------
  login_http: {
    cat: C.access, sev: 'alta', effort: 'bajo',
    title: 'Formulario con contraseña sin cifrar',
    client: 'Las contraseñas que se escriben en la página viajan sin cifrar.',
    fix: 'Activar HTTPS y asegurar que el atributo `action` de los formularios apunte a https://.',
  },
  admin_panel_db: {
    cat: C.access, sev: 'alta', effort: 'bajo',
    title: 'Administrador de base de datos accesible desde internet',
    client: 'La herramienta para manejar la base de datos (phpMyAdmin/Adminer) está abierta al público. Si adivinan la clave, tienen acceso a todo.',
    fix: 'Quitarla o restringir por IP. Apache: `<Directory /ruta/phpmyadmin> Require ip TU.IP.PUBLICA </Directory>`. Adminer: borrar el archivo cuando no se use.',
  },
  login_no_captcha: {
    cat: C.access, sev: 'media', effort: 'bajo',
    title: 'Login de administración sin protección visible contra fuerza bruta',
    client: 'No se ve captcha ni protección en la página de acceso. Programas automáticos pueden probar miles de contraseñas.',
    fix: 'WordPress: instalar Wordfence o Limit Login Attempts Reloaded + Cloudflare Turnstile; activar doble factor (2FA) para admins. Otra opción: proteger /wp-login.php con contraseña extra o restricción por IP.',
  },
  admin_exposed: {
    cat: C.access, sev: 'info',
    title: 'Página de login de administración pública',
    client: 'La página de acceso al panel está en la dirección por defecto, lo que facilita los intentos de ataque automatizados.',
    fix: 'Opcional: cambiar la URL de login (WPS Hide Login) y aplicar las protecciones de fuerza bruta.',
  },
  xmlrpc: {
    cat: C.access, sev: 'media', effort: 'bajo',
    title: 'XML-RPC activo en WordPress',
    client: 'Una puerta antigua de WordPress permite probar cientos de contraseñas en un solo intento y se usa en ataques.',
    fix: 'Si no se usa Jetpack ni la app móvil, bloquear: Apache `.htaccess`:\n```\n<Files xmlrpc.php>\nRequire all denied\n</Files>\n```\no plugin "Disable XML-RPC".',
  },
  user_enum: {
    cat: C.access, sev: 'media', effort: 'bajo',
    title: 'Se pueden obtener los nombres de usuario',
    client: 'Cualquiera puede ver los nombres de usuario de los administradores. Con eso, solo falta adivinar la contraseña.',
    fix: 'Bloquear /wp-json/wp/v2/users para no autenticados y la redirección ?author=. Con Wordfence: "Prevent discovery of usernames". Código (functions.php):\n```\nadd_filter(\'rest_endpoints\', function($e){ if(!is_user_logged_in()){ unset($e[\'/wp/v2/users\'], $e[\'/wp/v2/users/(?P<id>[\\d]+)\']); } return $e; });\n```',
  },
  access_ok: { cat: C.access, sev: 'ok', title: 'No se encontraron paneles sensibles abiertos' },

  // ---------- CMS / OUTDATED ----------
  wp_outdated: {
    cat: C.outdated, sev: 'alta', effort: 'medio',
    title: 'WordPress desactualizado',
    client: 'La versión de WordPress tiene fallas de seguridad conocidas y públicas que ya fueron corregidas en versiones nuevas.',
    fix: 'Respaldar (archivos + base de datos) y actualizar desde Escritorio → Actualizaciones. Activar actualizaciones automáticas menores: `define(\'WP_AUTO_UPDATE_CORE\', \'minor\');`',
  },
  wp_version_exposed: {
    cat: C.cms, sev: 'baja', effort: 'bajo',
    title: 'WordPress muestra su versión',
    client: 'Revelar la versión facilita buscar fallas específicas.',
    fix: 'Quitar el generator (functions.php: `remove_action(\'wp_head\', \'wp_generator\');`) y borrar/bloquear readme.html.',
  },
  plugin_outdated: {
    cat: C.outdated, sev: 'alta', effort: 'medio',
    title: 'Plugins desactualizados',
    client: 'Los plugins desactualizados son la causa número uno de hackeos en WordPress.',
    fix: 'Actualizar los plugins de la lista. Revisar vulnerabilidades conocidas de cada uno en https://wpscan.com/plugins o https://patchstack.com/database. Eliminar los plugins que no se usen.',
  },
  plugin_abandoned: {
    cat: C.outdated, sev: 'media', effort: 'medio',
    title: 'Plugins retirados o sin mantenimiento',
    client: 'Algunos plugins ya no existen en el repositorio oficial o llevan años sin actualizarse: si tienen fallas, nadie las va a corregir.',
    fix: 'Buscar reemplazos mantenidos. Un plugin "cerrado" en wordpress.org muchas veces fue retirado por un problema de seguridad.',
  },
  theme_outdated: {
    cat: C.outdated, sev: 'media', effort: 'medio',
    title: 'Tema desactualizado',
    client: 'El diseño de la página usa una versión antigua que puede tener fallas conocidas.',
    fix: 'Actualizar el tema (respaldar antes; si fue modificado directamente, migrar cambios a un tema hijo).',
  },
  js_outdated: {
    cat: C.outdated, sev: 'media', effort: 'medio',
    title: 'Librerías JavaScript con vulnerabilidades conocidas',
    client: 'La página usa versiones antiguas de librerías que tienen fallas públicas.',
    fix: 'Actualizar las librerías de la evidencia (jQuery ≥ 3.5.0, Bootstrap ≥ 3.4.1/4.3.1, reemplazar AngularJS 1.x). En WordPress suele venir de un tema o plugin antiguo.',
  },
  mixed_content: {
    cat: C.https, sev: 'media', effort: 'bajo',
    title: 'Contenido mixto (recursos cargados sin HTTPS)',
    client: 'Parte de la página (imágenes o scripts) se carga sin cifrar, lo que debilita la seguridad y puede romper el candado del navegador.',
    fix: 'Cambiar las URLs http:// por https:// (WordPress: plugin "Better Search Replace" sobre la base de datos). Rápido: cabecera `Content-Security-Policy: upgrade-insecure-requests`.',
  },
  no_sri: {
    cat: C.headers, sev: 'baja', effort: 'bajo',
    title: 'Scripts externos sin verificación de integridad',
    client: 'Si el proveedor externo de un script es hackeado, el código malicioso llegaría directo a esta página.',
    fix: 'Agregar `integrity="sha384-..." crossorigin="anonymous"` a los scripts de CDN (https://www.srihash.org).',
  },

  // ---------- EMAIL / DNS ----------
  no_spf: {
    cat: C.email, sev: 'media', effort: 'bajo',
    title: 'El dominio no tiene registro SPF',
    client: 'Cualquiera puede enviar correos haciéndose pasar por la empresa (phishing a clientes) y los correos legítimos tienen más probabilidad de caer en spam.',
    fix: 'Crear registro TXT en el DNS del dominio raíz. Ejemplo Google Workspace: `v=spf1 include:_spf.google.com ~all`. Microsoft 365: `v=spf1 include:spf.protection.outlook.com ~all`. Agregar los includes de otros servicios que envíen correo (hosting, Mailchimp, etc.).',
  },
  spf_weak: {
    cat: C.email, sev: 'alta', effort: 'bajo',
    title: 'Registro SPF permite a cualquiera enviar correo',
    client: 'La configuración actual autoriza a cualquier servidor del mundo a enviar correos a nombre de la empresa.',
    fix: 'Cambiar `+all` o `?all` por `~all` (o `-all` cuando esté verificado que todos los servicios están incluidos).',
  },
  no_dmarc: {
    cat: C.email, sev: 'media', effort: 'bajo',
    title: 'El dominio no tiene DMARC',
    client: 'Sin DMARC, Gmail y Outlook no saben qué hacer con correos falsos que usan el nombre de la empresa. Google y Yahoo ya lo exigen para enviar correo masivo.',
    fix: 'Crear TXT en `_dmarc.dominio.cl`: `v=DMARC1; p=none; rua=mailto:dmarc@dominio.cl` → monitorear unas semanas → subir a `p=quarantine` y luego `p=reject`.',
  },
  dmarc_none: {
    cat: C.email, sev: 'baja', effort: 'bajo',
    title: 'DMARC en modo solo monitoreo (p=none)',
    client: 'DMARC está configurado pero no bloquea los correos falsos.',
    fix: 'Revisar los reportes y subir la política a `p=quarantine` y luego `p=reject`.',
  },
  email_ok: { cat: C.email, sev: 'ok', title: 'SPF y DMARC configurados' },

  // ---------- SUBDOMAINS ----------
  subdomain_takeover: {
    cat: C.subdomains, sev: 'critica', effort: 'bajo',
    title: 'Subdominio vulnerable a secuestro',
    client: 'Un subdominio apunta a un servicio que ya no existe. Un atacante puede registrarlo y publicar lo que quiera bajo el nombre de la empresa (phishing, malware).',
    fix: 'Eliminar el registro CNAME del DNS (evidencia) o volver a crear el recurso en el servicio indicado.',
  },
  dangling_cname: {
    cat: C.subdomains, sev: 'alta', effort: 'bajo',
    title: 'Subdominios apuntando a destinos inexistentes',
    client: 'Algunos subdominios apuntan a direcciones que ya no existen; según el servicio, podrían ser tomados por terceros.',
    fix: 'Revisar y eliminar los registros DNS de la evidencia si ya no se usan.',
  },
  staging_exposed: {
    cat: C.subdomains, sev: 'baja', effort: 'bajo',
    title: 'Entornos de prueba o antiguos públicos',
    client: 'Hay versiones de prueba o antiguas de la web publicadas. Suelen estar menos protegidas y desactualizadas.',
    fix: 'Revisar los subdominios listados. Protegerlos con contraseña (autenticación básica) o eliminarlos si no se usan.',
  },
  subdomains_info: { cat: C.subdomains, sev: 'info', title: 'Subdominios encontrados en registros públicos', client: 'Listado de subdominios conocidos públicamente.', fix: 'Revisar que todos estén en uso y actualizados.' },

  // ---------- INFO ----------
  no_securitytxt: {
    cat: C.info, sev: 'info',
    title: 'Sin archivo security.txt',
    client: 'No hay un canal publicado para que investigadores reporten fallas de seguridad.',
    fix: 'Crear `/.well-known/security.txt` con `Contact: mailto:seguridad@dominio.cl` y `Expires:` (https://securitytxt.org).',
  },
  robots_sensitive: {
    cat: C.info, sev: 'info',
    title: 'robots.txt revela rutas internas',
    client: 'El archivo robots.txt lista rutas que parecen privadas.',
    fix: 'robots.txt no protege nada: esas rutas deben protegerse con autenticación. Evitar listar rutas sensibles.',
  },
  tech_detected: { cat: C.info, sev: 'info', title: 'Tecnologías detectadas', client: 'Software identificado en la página.', fix: 'Mantener todo actualizado.' },

  // ---------- CLAVES / CÓDIGO ----------
  exposed_secret: {
    cat: C.secrets, sev: 'critica', effort: 'medio',
    title: 'Claves secretas visibles en el código público',
    client: 'El código que descarga cualquier visitante contiene claves privadas de servicios (pagos, correo, nube). Con ellas un tercero puede usar esas cuentas a nombre de la empresa, cobrar, enviar correos o generar gastos.',
    fix: '1) **Revocar y regenerar cada clave de inmediato** en el panel del servicio (Stripe, AWS, Mercado Pago, etc.): asumir que ya fue copiada.\n2) Sacar la clave del código del navegador: debe vivir solo en el servidor (variables de entorno) y el navegador debe pedirle al servidor que haga la operación.\n3) Next.js/React/Vite: solo las variables con prefijo `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` llegan al navegador; nunca pongas secretos con ese prefijo.\n4) Revisar el historial de uso del servicio por movimientos que no reconozcas.',
  },
  supabase_service_key: {
    cat: C.secrets, sev: 'critica', effort: 'medio',
    title: 'Clave "service_role" de Supabase expuesta',
    client: 'La llave maestra de la base de datos está en el código público. Permite leer, modificar o borrar todos los datos, saltándose cualquier protección.',
    fix: 'Regenerar las claves en Supabase → Project Settings → API (JWT secret). En el navegador solo debe usarse la clave `anon`, con Row Level Security activado en todas las tablas.',
  },
  google_api_key: {
    cat: C.secrets, sev: 'baja', effort: 'bajo',
    title: 'Clave de Google visible: verificar que esté restringida',
    client: 'Las claves de Google Maps o Firebase suelen ir en el código del navegador, pero si no están restringidas, otros pueden usarlas y la cuenta paga el consumo.',
    fix: 'En Google Cloud Console → APIs y servicios → Credenciales → la clave → "Restricciones de aplicación: sitios web (HTTP referrers)" con tu dominio, y "Restricciones de API" solo a las APIs que usas. Poner alertas de presupuesto.',
  },
  firebase_config: {
    cat: C.secrets, sev: 'info',
    title: 'Usa Firebase: revisar las reglas de seguridad',
    client: 'La página usa Firebase. Su configuración pública es normal, pero la seguridad depende de las reglas de la base de datos.',
    fix: 'En Firebase Console → Firestore/Realtime Database/Storage → Reglas: confirmar que no existan reglas `allow read, write: if true;` y que los datos exijan usuario autenticado. Usar App Check.',
  },
  source_maps: {
    cat: C.secrets, sev: 'media', effort: 'bajo',
    title: 'Código fuente original descargable (source maps)',
    client: 'Se puede descargar el código fuente original de la aplicación, con comentarios y estructura interna. Facilita encontrar fallas y a veces incluye datos internos.',
    fix: 'Desactivar los source maps en producción. Next.js: `productionBrowserSourceMaps: false` (por defecto). Vite: `build.sourcemap: false`. Webpack: `devtool: false`. O bloquear `*.map` en el servidor.',
  },
  secrets_ok: { cat: C.secrets, sev: 'ok', title: 'No se encontraron claves secretas en el código público' },

  // ---------- FALLAS CONOCIDAS ----------
  known_vulns: {
    cat: C.outdated, sev: 'alta', effort: 'medio',
    title: 'Versiones con vulnerabilidades públicas conocidas',
    client: 'Algunos componentes de la página tienen fallas de seguridad documentadas públicamente. Los atacantes usan programas automáticos que buscan justamente estas versiones.',
    fix: 'Actualizar cada componente de la lista a la versión indicada en "corregido en". Si un componente dice "sin parche", reemplazarlo o desactivarlo. Detalle de cada falla: buscar el código (CVE o GHSA) en https://wpscan.com o https://osv.dev.',
  },
  wpscan_unchecked: {
    cat: C.outdated, sev: 'info',
    title: 'Fallas conocidas de WordPress no verificadas',
    client: 'No se consultó la base de vulnerabilidades de WordPress en este análisis.',
    fix: 'Crear una cuenta gratuita en https://wpscan.com/register (25 consultas diarias) y agregar el token como variable `WPSCAN_API_TOKEN` en Railway. Los resultados se guardan 24 h para ahorrar consultas.',
  },

  // ---------- PUERTOS ----------
  open_ports_risky: {
    cat: C.ports, sev: 'alta', effort: 'medio',
    title: 'Servicios sensibles expuestos a internet',
    client: 'El servidor tiene abiertos servicios que no deberían ser accesibles desde internet (bases de datos, escritorio remoto, etc.). Son blancos frecuentes de robo de datos y ransomware.',
    fix: 'Cerrar esos puertos en el firewall del servidor o del proveedor (permitir solo IPs de confianza o acceso por VPN). Ejemplo con UFW: `ufw deny 3306` / `ufw allow from TU.IP to any port 22`. Las bases de datos deben escuchar solo en `127.0.0.1` (MySQL: `bind-address = 127.0.0.1`).',
  },
  shodan_cves: {
    cat: C.ports, sev: 'media', effort: 'medio',
    title: 'Posibles vulnerabilidades en el software del servidor',
    client: 'Según los datos públicos de Shodan, el software del servidor podría tener fallas conocidas. Es una estimación por versión que hay que confirmar.',
    fix: 'Confirmar con el proveedor de hosting las versiones de Apache/Nginx/OpenSSH/PHP y actualizar el sistema (`apt update && apt upgrade`). En hosting compartido, consultar al soporte. Shodan deduce estas fallas por versión, así que pueden ser falsos positivos si el sistema aplica parches sin cambiar la versión.',
  },
  ports_info: { cat: C.ports, sev: 'info', title: 'Puertos abiertos según Shodan', client: 'Servicios visibles desde internet.', fix: 'Revisar que cada servicio abierto sea necesario.' },
  ports_ok: { cat: C.ports, sev: 'ok', title: 'No hay servicios sensibles expuestos (según Shodan)' },

  // ---------- SPAM ----------
  spam_listed: {
    cat: C.blacklist, sev: 'alta', effort: 'medio',
    title: 'El dominio o el servidor de correo está en listas de spam',
    client: 'El dominio o el servidor que envía sus correos aparece en listas antispam. Por eso los correos de la empresa pueden estar llegando a la carpeta de spam o siendo rechazados.',
    fix: 'Buscar la causa (cuenta de correo hackeada enviando spam, formulario usado para spam, servidor compartido con otros clientes que hacen spam). Limpiar y luego pedir la eliminación: Spamhaus → https://check.spamhaus.org · SpamCop se borra solo en 24 h si cesa el spam. En hosting compartido, pedir al proveedor un cambio de IP de envío o usar un servicio de correo (Google Workspace, Microsoft 365).',
  },
  spam_unchecked: {
    cat: C.blacklist, sev: 'info',
    title: 'Algunas listas de spam no se pudieron consultar',
    client: 'Algunas listas antispam no respondieron a la consulta.',
    fix: 'Spamhaus bloquea consultas desde DNS públicos. Crear una clave gratuita en https://www.spamhaus.com/free-trial/sign-up-for-a-free-data-query-service-account/ y agregarla como `SPAMHAUS_DQS_KEY` en Railway.',
  },
  spam_ok: { cat: C.blacklist, sev: 'ok', title: 'No aparece en listas de spam' },

  // ---------- DOMINIO ----------
  domain_expired: {
    cat: C.email, sev: 'critica', effort: 'bajo',
    title: 'El dominio está vencido',
    client: 'El dominio no fue renovado. La página y los correos pueden dejar de funcionar en cualquier momento y el dominio puede quedar libre para que otra persona lo registre.',
    fix: 'Renovar de inmediato en el agente registrador (en .cl: https://www.nic.cl). En .cl hay 30 días de restauración pagando la tarifa correspondiente.',
  },
  domain_expiring: {
    cat: C.email, sev: 'media', effort: 'bajo',
    title: 'El dominio vence pronto',
    client: 'Si el dominio no se renueva a tiempo, la página y el correo dejan de funcionar y otra persona podría registrarlo.',
    fix: 'Renovar el dominio (idealmente por varios años) y activar la renovación automática en el registrador. Confirmar que el correo de contacto del dominio sea uno que se revise.',
  },
  domain_ok: { cat: C.email, sev: 'ok', title: 'El dominio está vigente' },

  // ---------- CORREO EXTRA ----------
  no_mx: {
    cat: C.email, sev: 'info',
    title: 'El dominio no recibe correo (sin registros MX)',
    client: 'El dominio no tiene configurado un servidor de correo.',
    fix: 'Si el dominio no envía correo, proteger igual contra suplantación con SPF `v=spf1 -all` y DMARC `v=DMARC1; p=reject`.',
  },
  dkim_missing: {
    cat: C.email, sev: 'baja', effort: 'bajo',
    title: 'No se encontró firma DKIM',
    client: 'DKIM firma los correos para demostrar que son auténticos. Sin él, los correos legítimos tienen más riesgo de caer en spam. (Se revisan los nombres más comunes; podría existir con otro nombre.)',
    fix: 'Activar DKIM en el proveedor de correo: Google Workspace → Admin → Apps → Gmail → Autenticar correo. Microsoft 365 → Defender → Políticas → DKIM. cPanel → Email Deliverability. Luego publicar el registro TXT que entregan.',
  },
  no_mta_sts: {
    cat: C.email, sev: 'info',
    title: 'Sin MTA-STS (cifrado obligatorio del correo)',
    client: 'MTA-STS obliga a que los correos que recibe la empresa viajen cifrados. Es una protección avanzada recomendada.',
    fix: 'Publicar TXT `_mta-sts.dominio.cl` con `v=STSv1; id=20260101` y el archivo `https://mta-sts.dominio.cl/.well-known/mta-sts.txt` con `version: STSv1`, `mode: enforce`, los `mx:` y `max_age: 604800`. Agregar también `_smtp._tls` TXT `v=TLSRPTv1; rua=mailto:tls@dominio.cl`.',
  },

  // ---------- FORMULARIOS ----------
  form_http: {
    cat: C.access, sev: 'alta', effort: 'bajo',
    title: 'Formularios con datos personales enviados sin cifrar',
    client: 'Hay formularios que envían datos de las personas (nombre, correo, teléfono, RUT) por una conexión sin cifrar.',
    fix: 'Activar HTTPS en todo el sitio y cambiar el `action` de los formularios a https://.',
  },
  form_external: {
    cat: C.access, sev: 'media', effort: 'bajo',
    title: 'Formularios que envían datos a otros dominios',
    client: 'Algunos formularios mandan la información que escriben los visitantes a un sitio externo. Puede ser un servicio legítimo (Mailchimp, HubSpot), pero si no es reconocido puede tratarse de un formulario alterado para robar datos.',
    fix: 'Confirmar con el cliente que cada dominio de la lista es un servicio contratado. Si alguno no es reconocido, revisar el sitio como comprometido.',
  },
  form_no_captcha: {
    cat: C.access, sev: 'baja', effort: 'bajo',
    title: 'Formularios de contacto sin protección anti-spam',
    client: 'Los formularios no tienen captcha ni protección visible: suelen recibir spam automatizado y pueden usarse para enviar correos masivos desde el servidor.',
    fix: 'Agregar Cloudflare Turnstile o reCAPTCHA v3 (WordPress: plugin del formulario → integración; Contact Form 7 → Integración → Turnstile/reCAPTCHA) o un campo honeypot.',
  },

  // ---------- PRIVACIDAD ----------
  no_privacy_policy: {
    cat: C.privacy, sev: 'media', effort: 'bajo',
    title: 'No se encontró política de privacidad',
    client: 'La página recolecta datos personales (formularios o rastreadores) y no muestra una política de privacidad. La nueva Ley de Protección de Datos Personales (Ley 21.719, que según la Ley 21.855 comenzará a regir el 15 de octubre de 2027) exige informar qué datos se recolectan, para qué y cómo ejercer los derechos.',
    fix: 'Publicar una página de política de privacidad enlazada en el pie de página y junto a cada formulario: responsable, datos que se recogen, finalidad, base legal, terceros con quien se comparten (Google, Meta, etc.), plazo de conservación y cómo ejercer los derechos (acceso, rectificación, supresión, oposición, portabilidad). Recomendado revisarla con un abogado.',
  },
  trackers_no_consent: {
    cat: C.privacy, sev: 'media', effort: 'bajo',
    title: 'Rastreadores de terceros sin aviso de cookies',
    client: 'La página carga herramientas de seguimiento de terceros (por ejemplo, de Google, Meta o TikTok) sin pedir permiso ni avisar. Con la nueva ley de datos personales, este tratamiento debe informarse y en varios casos requiere consentimiento.',
    fix: 'Instalar un gestor de consentimiento (CookieYes, Complianz o Cookiebot en WordPress; para Next.js: Cookiebot/CookieYes o Google Consent Mode v2) y configurar que los rastreadores se carguen solo después de aceptar.',
  },
  trackers_info: { cat: C.privacy, sev: 'info', title: 'Rastreadores de terceros detectados', client: 'Servicios externos que reciben datos de navegación de los visitantes.', fix: 'Mencionarlos en la política de privacidad.' },
  privacy_ok: { cat: C.privacy, sev: 'ok', title: 'Política de privacidad y aviso de cookies presentes' },

  crawl_info: { cat: C.info, sev: 'info', title: 'Páginas revisadas', client: 'Páginas internas analizadas.', fix: 'Se revisan hasta 40 páginas internas siguiendo los enlaces del sitio.' },
};

module.exports = { catalog, C };
