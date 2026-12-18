@echo off
REM ===========================================================
REM  agent 标准验证脚本(Windows)
REM  用法: agent\scripts\verify.bat  [--quick]
REM
REM  vet 带 -unsafeptr=false 的原因见 verify.sh 头部注释与
REM  agent\internal\diag\capture_windows.go 的 copyDIBToRGBA。
REM  若杀软拦截 go test 在 %%TEMP%% 生成的测试二进制,
REM  本脚本会自动改为在 build\verify\ 下编译再执行。
REM ===========================================================
setlocal

cd /d "%~dp0.."

echo ==^> go build ./...
go build ./... || exit /b 1

echo ==^> gofmt -l (应无输出)
set "UNFMT=%TEMP%\verify_gofmt.txt"
gofmt -l . > "%UNFMT%" 2>nul
for %%A in ("%UNFMT%") do if %%~zA GTR 0 (
  type "%UNFMT%"
  echo [X] 存在未格式化文件
  exit /b 1
)

echo ==^> go vet -unsafeptr=false ./...
go vet -unsafeptr=false ./... || exit /b 1

if /i "%~1"=="--quick" (
  echo ==^> 完成 --quick
  exit /b 0
)

echo ==^> go test ./...
go test ./... > "%TEMP%\verify_test.log" 2>&1
if not errorlevel 1 (
  type "%TEMP%\verify_test.log"
  echo ==^> 全部验证通过
  exit /b 0
)
type "%TEMP%\verify_test.log"

findstr /c:"Access is denied" "%TEMP%\verify_test.log" >nul 2>nul
if errorlevel 1 (
  echo [X] 测试失败^(非杀软拦截^)
  exit /b 1
)

echo ==^> 检测到杀软拦截,改用工作区编译测试后执行
if not exist "build\verify" mkdir "build\verify"
set "FAILED=0"
for /f "delims=" %%p in ('go list ./...') do call :runpkg "%%p"
if "%FAILED%"=="1" exit /b 1
echo ==^> 全部验证通过^(工作区编译模式^)
exit /b 0

:runpkg
set "PKG=%~1"
for %%N in ("%~1") do set "NAME=%%~nxN"
for /f "delims=" %%C in ('go list -f "{{len .TestGoFiles}},{{len .XTestGoFiles}}" "%PKG%" 2^>nul') do set "COUNTS=%%C"
if "%COUNTS%"=="0,0" (
  echo     ^(跳过,无测试文件^) %PKG%
  goto :eof
)
go test -c -o "build\verify\%NAME%.test.exe" "%PKG%" >nul 2>&1
if errorlevel 1 (
  echo [X] %PKG% 编译测试失败
  set "FAILED=1"
  goto :eof
)
"build\verify\%NAME%.test.exe" >nul 2>&1
if errorlevel 1 (
  echo [X] %PKG% 测试失败
  set "FAILED=1"
) else (
  echo     ok  %PKG%
)
goto :eof
