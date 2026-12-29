@echo off
setlocal
cd /d "%~dp0"

echo ==================================================
echo   Memulai kompilasi Agamtama Engine (Windows)...
echo ==================================================

gcc -O2 -Wall -D_WIN32_WINNT=0x0601 -DAGAM_ENABLE_SSL -DAGAM_ENABLE_MYSQL -DAGAM_GZIP -Izlib-1.4 ^
  -Iopenssl-4.1.0/include ^
  -I"C:\TDM-GCC-64_v2\proyek 01\proyek\agamtama 4.1\linux_port\curl-main\include" ^
  -I"C:\TDM-GCC-64_v2\proyek 01\proyek\mysql-connector-c\include" ^
  main.c agam_core.c agam_crypto_sess.c agam_db.c agam_http_net.c agam_ai_analitik.c ^
  agam_compiler.c agam_vm.c agam_async_task.c agam_smtp.c agam_ws.c agam_iot_transpile.c agam_mcp.c agam_exec.c agam_data.c ^
  sqlite3.o "curl-main\lib\libcurl.dll.a" ^
  -Lopenssl-4.1.0/lib ^
  -L"C:\TDM-GCC-64_v2\proyek 01\proyek\mysql-connector-c\lib" ^
  -lssl -lcrypto -lmysql libz.a -lcrypt32 -lws2_32 -lwinhttp -lbcrypt ^
  -o agamtama.exe

if errorlevel 1 (
  echo.
  echo [GAGAL] Kompilasi error! Cek pesan di atas.
  pause
  exit /b 1
)

echo.
echo [SUKSES] File agamtama.exe berhasil dibuat!
pause