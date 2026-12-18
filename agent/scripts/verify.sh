#!/usr/bin/env bash
# 标准验证脚本:编译 + 格式检查 + vet + 测试
#
# 用法:
#   bash agent/scripts/verify.sh          # 完整验证
#   bash agent/scripts/verify.sh --quick  # 仅 build + gofmt + vet
#
# 为什么 vet 带 -unsafeptr=false:
#   capture_windows.go 通过 CreateDIBSection 拿到 GDI 分配的像素缓冲区指针(uintptr),
#   再转成 unsafe.Pointer 逐像素读取。这是 Windows 屏幕捕获的标准做法——缓冲区生命
#   周期由 CreateDIBSection/DeleteObject 管理而非 Go GC,vet 的 unsafeptr 分析器无法
#   证明其安全,只能保守报 "possible misuse of unsafe.Pointer"。该转换已隔离在单个
#   带 //go:nocheckptr 的函数 copyDIBToRGBA 内,指针在 defer DeleteObject 前一直有效。
#   其余 vet 分析器保持全部启用 —— 请勿整体关闭 vet。
#
# 为什么测试失败会重试一次:
#   部分 Windows 杀软会拦截 go test 在临时目录生成并执行的测试二进制
#   (报 "fork/exec ... Access is denied"),这不是代码失败。遇到时脚本改为
#   go test -c 编译到 build/verify/ 再直接执行,绕开 go test 的内部启动方式。
set -euo pipefail

cd "$(dirname "$0")/.."

QUICK=0
if [[ "${1:-}" == "--quick" ]]; then
  QUICK=1
fi

echo "==> go build ./..."
go build ./...

echo "==> gofmt -l (应无输出)"
UNFORMATTED="$(gofmt -l . | grep -v '^$' || true)"
if [[ -n "$UNFORMATTED" ]]; then
  echo "以下文件未格式化:" >&2
  echo "$UNFORMATTED" >&2
  exit 1
fi

# unsafeptr 例外见文件头;其余分析器全部启用。
echo "==> go vet -unsafeptr=false ./..."
go vet -unsafeptr=false ./...

if [[ "$QUICK" -eq 1 ]]; then
  echo "==> 完成(--quick)"
  exit 0
fi

echo "==> go test ./..."
if go test ./... 2>&1 | tee /tmp/verify-test.log; then
  echo "==> 全部验证通过"
  exit 0
fi

# go test 失败:若原因是杀软拦截测试可执行文件,改用编译到工作区再执行。
if ! grep -q "Access is denied" /tmp/verify-test.log; then
  echo "[X] 测试失败(非杀软拦截),详见上方输出" >&2
  exit 1
fi

echo "==> 检测到杀软拦截临时目录测试二进制,改用工作区编译再执行"
mkdir -p build/verify
FAILED=0
while IFS= read -r pkg; do
  name="$(basename "$pkg")"
  # 无测试文件的包直接跳过,否则 go test -c 会因 "no test files" 失败
  counts="$(go list -f '{{len .TestGoFiles}},{{len .XTestGoFiles}}' "$pkg" 2>/dev/null || echo "0,0")"
  if [[ "$counts" == "0,0" ]]; then
    echo "    (跳过,无测试文件) $pkg"
    continue
  fi
  if go test -c -o "build/verify/${name}.test.exe" "$pkg" 2>/tmp/verify-compile.err; then
    if ! "./build/verify/${name}.test.exe" >/tmp/verify-run.log 2>&1; then
      echo "[X] $pkg 测试失败" >&2
      tail -20 /tmp/verify-run.log >&2
      FAILED=1
    else
      echo "    ok  $pkg"
    fi
  else
    echo "[X] $pkg 编译测试失败" >&2
    cat /tmp/verify-compile.err >&2
    FAILED=1
  fi
done < <(go list ./...)

if [[ "$FAILED" -ne 0 ]]; then
  exit 1
fi
echo "==> 全部验证通过(工作区编译模式)"
