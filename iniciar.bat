@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
set "PY=py -3"
py -3 --version >nul 2>&1 || set "PY=python"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 (
  echo Necesitas Python 3.10 o superior: https://www.python.org/downloads/
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Preparando el programa por primera vez.
  %PY% -m venv .venv
  if errorlevel 1 goto error
)
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto error
if not exist ".env" (
  copy ".env.example" ".env" >nul
  echo Se creo el archivo .env con la configuracion.
)
".venv\Scripts\python.exe" -m soc_ia %*
if errorlevel 1 goto error
exit /b 0
:error
echo.
echo El programa no pudo continuar. Revisa el mensaje de arriba.
pause
exit /b 1
