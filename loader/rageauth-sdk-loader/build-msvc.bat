@echo off
setlocal

cl /nologo /std:c++17 /EHsc /W4 /O2 ^
  /I third_party ^
  /I ..\rageauth-loader-gateway-sdk ^
  main.cpp ^
  /Fe:rageauth-loader-v1.1.exe

if errorlevel 1 exit /b 1
echo Built rageauth-loader-v1.1.exe
