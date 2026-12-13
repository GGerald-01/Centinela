@echo off
chcp 65001 >nul
title Centinela (local)
cd /d "%~dp0"

REM ==== Claves opcionales: pegue sus valores despues del signo = ====
set WPSCAN_API_TOKEN=
set PAGESPEED_API_KEY=
REM ===================================================================

set APP_PASSWORD=local
set PORT=3000

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Falta instalar Node.js. Descarguelo desde https://nodejs.org ^(version LTS^),
  echo  instalelo y vuelva a abrir este archivo.
  echo.
  start https://nodejs.org
  pause
  exit /b
)

if not exist node_modules (
  echo Instalando componentes por primera vez ^(tarda un minuto^)...
  call npm install --omit=dev
)

echo.
echo  Centinela local: http://localhost:3000   ^(contrasena: local^)
echo  Para cerrarlo, cierre esta ventana.
echo.
start "" http://localhost:3000
node server.js
pause
