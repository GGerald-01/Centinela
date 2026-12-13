#!/bin/bash
cd "$(dirname "$0")"
# Claves opcionales: pegue sus valores entre las comillas
export WPSCAN_API_TOKEN=""
export PAGESPEED_API_KEY=""
export APP_PASSWORD="local"
export PORT=3000
if ! command -v node >/dev/null; then echo "Falta Node.js: descárguelo desde https://nodejs.org (LTS)"; open https://nodejs.org; read -p "Enter para salir"; exit 1; fi
[ -d node_modules ] || npm install --omit=dev
echo "Centinela local: http://localhost:3000 (contraseña: local)"
(sleep 2; open http://localhost:3000) &
node server.js
