@echo off
setlocal

set "ROOT=%~dp0"
set "SRC=%ROOT%main.cpp"
set "OUT=%ROOT%milp_active_sboxes.exe"

cl /nologo /std:c++17 /EHsc /O2 /utf-8 "%SRC%" /link /SUBSYSTEM:CONSOLE /OUT:"%OUT%"
copy /Y "%~dp0minisat-build\Release\minisat.exe" "%~dp0minisat" >nul
copy /Y "%~dp0minisat-build\Release\minisat.exe" "%~dp0minisat.exe" >nul

if errorlevel 1 exit /b 1
echo Built %OUT%
