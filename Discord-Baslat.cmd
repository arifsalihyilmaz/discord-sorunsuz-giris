@ECHO OFF
REM Surucusuz Discord baslatici. Yonetici izni GEREKMEZ.
REM 1) Acik Discord'u kapatir (arka planda calisan kopya proxy'yi kullanmaz).
REM 2) Yerel proxy'yi ayri bir pencerede baslatir.
REM 3) Discord'u bu proxy'yi kullanacak sekilde acar.
PUSHD "%~dp0"

set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY where python >nul 2>nul && set PY=python
if not defined PY (
  echo Python bulunamadi. https://www.python.org adresinden Python 3 kurun.
  pause
  exit /b 1
)

set APP=
for /d %%d in ("%LOCALAPPDATA%\Discord\app-*") do set APP=%%d
if not defined APP (
  echo Discord kurulu gorunmuyor: %LOCALAPPDATA%\Discord
  pause
  exit /b 1
)

taskkill /IM Discord.exe /F >nul 2>nul
taskkill /FI "WINDOWTITLE eq Discord Proxy (kapatmayin)*" /F >nul 2>nul
REM Calisan eski proxy kopyalarini kapat.
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*discord_proxy.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>nul
timeout /t 2 /nobreak >nul
del "%~dp0proxy.log" >nul 2>nul

REM Discord'un guncelleyicisi ALL_PROXY degiskenini okur ve SOCKS5 konusur.
set HTTPS_PROXY=
set HTTP_PROXY=
set ALL_PROXY=socks5h://127.0.0.1:8881

start "Discord Proxy (kapatmayin)" /MIN %PY% "%~dp0discord_proxy.py"
echo Baglanti yontemi deneniyor, 12 saniye bekleyin...
timeout /t 12 /nobreak >nul

start "" "%APP%\Discord.exe" --proxy-server=http://127.0.0.1:8881
POPD
