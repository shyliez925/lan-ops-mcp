<#
.SYNOPSIS
    使用企业内部 CA 签发的代码签名证书对 ops-agent.exe 执行 Authenticode 签名。

.DESCRIPTION
    在企业内网环境中，未签名的 Go/Rust/C# 可执行文件在通过 AD GPO 批量下发时，
    容易触发 Windows Defender SmartScreen 拦截或终端 EDR 误报。
    本脚本支持三种签名方式：
      1. 指定企业 CA 签发的 .pfx 证书文件（-PfxPath）
      2. 使用已导入本机证书存储区的代码签名证书（-Thumbprint）
      3. 测试环境一键生成自签名代码签名证书（-CreateTestCert）

    默认适配离线/内网环境：仅当传入 -TimestampUrl 且未指定 -Offline 时附加时间戳。

.EXAMPLE
    # 使用企业内网 CA 签发的 PFX 文件离线签名
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -PfxPath ".\corp-codesign.pfx" -Offline

.EXAMPLE
    # 使用 Windows 证书存储区中已导入的企业代码签名证书签名
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -Thumbprint "A1B2C3D4E5F6..." -Offline

.EXAMPLE
    # 实验室环境生成自签名代码签名证书并签名（需将导出的 .cer 通过 GPO 下发到受信任根/发布者）
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -CreateTestCert -Offline
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $false)]
    [string]$PfxPath = "",

    [Parameter(Mandatory = $false)]
    [SecureString]$PfxPassword,

    [Parameter(Mandatory = $false)]
    [string]$Thumbprint = "",

    [Parameter(Mandatory = $false)]
    [ValidateSet("CurrentUser", "LocalMachine")]
    [string]$StoreLocation = "CurrentUser",

    [Parameter(Mandatory = $false)]
    [string]$TimestampUrl = "",

    [Parameter(Mandatory = $false)]
    [switch]$Offline,

    [Parameter(Mandatory = $false)]
    [switch]$CreateTestCert,

    [Parameter(Mandatory = $false)]
    [string]$TestCertSubject = "CN=Lan-Ops-MCP Internal Code Signing"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    $kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) {
            return $found.FullName
        }
    }
    return $null
}

if (-not (Test-Path $BinaryPath)) {
    throw "目标二进制文件不存在: $BinaryPath"
}
$ResolvedBinary = (Resolve-Path $BinaryPath).Path

# 1. 如果需要创建测试用代码签名证书
if ($CreateTestCert) {
    Write-Host "[INFO] 正在本地证书存储区创建自签名代码签名证书 ($TestCertSubject)..." -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $TestCertSubject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(3) `
        -CertStoreLocation "Cert:\$StoreLocation\My"

    $Thumbprint = $cert.Thumbprint
    $cerOut = Join-Path (Split-Path $ResolvedBinary -Parent) "lan-ops-codesign-public.cer"
    Export-Certificate -Cert $cert -FilePath $cerOut -Force | Out-Null
    Write-Host "[OK]   测试证书已创建 (Thumbprint=$Thumbprint)" -ForegroundColor Green
    Write-Host "[TIP]  请通过 AD GPO 将 $cerOut 分发至终端的 [受信任的根证书颁发机构] 与 [受信任的发布者]。" -ForegroundColor Yellow
}

if ([string]::IsNullOrWhiteSpace($PfxPath) -and [string]::IsNullOrWhiteSpace($Thumbprint)) {
    throw "请至少指定 -PfxPath、-Thumbprint 或 -CreateTestCert 之一。"
}

# 2. 执行 Authenticode 签名（优先 signtool.exe，未安装 Windows SDK 时自动回退到 Set-AuthenticodeSignature）
$signTool = Find-SignTool
$useTimestamp = (-not $Offline) -and (-not [string]::IsNullOrWhiteSpace($TimestampUrl))

if ($signTool) {
    Write-Host "[INFO] 检测到 signtool.exe: $signTool" -ForegroundColor Cyan
    $argsList = @("sign", "/fd", "SHA256", "/v")

    if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        if (-not (Test-Path $PfxPath)) {
            throw "PFX 证书文件不存在: $PfxPath"
        }
        $argsList += @("/f", (Resolve-Path $PfxPath).Path)

        $plainPwd = $null
        if ($PfxPassword) {
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
            try { $plainPwd = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        } elseif ($env:CODESIGN_PFX_PASSWORD) {
            $plainPwd = $env:CODESIGN_PFX_PASSWORD
        }

        if ($plainPwd) {
            $argsList += @("/p", $plainPwd)
        }
    } else {
        $argsList += @("/sha1", $Thumbprint)
        if ($StoreLocation -eq "LocalMachine") {
            $argsList += "/sm"
        }
    }

    if ($useTimestamp) {
        $argsList += @("/tr", $TimestampUrl, "/td", "SHA256")
    } else {
        Write-Host "[INFO] 离线内网模式：跳过外部 RFC 3161 时间戳服务器。" -ForegroundColor DarkGray
    }

    $argsList += $ResolvedBinary
    & $signTool @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe 签名失败，退出码: $LASTEXITCODE"
    }
} else {
    Write-Host "[INFO] 未检测到 Windows SDK signtool.exe，使用 PowerShell Set-AuthenticodeSignature 签名..." -ForegroundColor Cyan
    $certObj = $null
    if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        if (-not (Test-Path $PfxPath)) {
            throw "PFX 证书文件不存在: $PfxPath"
        }
        $pwdToUse = $PfxPassword
        if (-not $pwdToUse -and $env:CODESIGN_PFX_PASSWORD) {
            $pwdToUse = ConvertTo-SecureString $env:CODESIGN_PFX_PASSWORD -AsPlainText -Force
        }
        $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            (Resolve-Path $PfxPath).Path,
            $pwdToUse,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    } else {
        $certObj = Get-Item "Cert:\$StoreLocation\My\$Thumbprint" -ErrorAction Stop
    }

    $signParams = @{
        FilePath      = $ResolvedBinary
        Certificate   = $certObj
        HashAlgorithm = "SHA256"
    }
    if ($useTimestamp) {
        $signParams["TimestampServer"] = $TimestampUrl
    }

    $result = Set-AuthenticodeSignature @signParams
    if ($result.Status -notin @("Valid", "UnknownError")) {
        throw "Set-AuthenticodeSignature 失败: $($result.Status) - $($result.StatusMessage)"
    }
}

# 3. 校验签名结果
$sig = Get-AuthenticodeSignature -FilePath $ResolvedBinary
Write-Host ""
Write-Host "================ Authenticode 签名校验结果 ================" -ForegroundColor Green
Write-Host "文件:      $ResolvedBinary"
Write-Host "状态:      $($sig.Status) ($($sig.StatusMessage))"
Write-Host "签发主体:  $($sig.SignerCertificate.Subject)"
Write-Host "指纹:      $($sig.SignerCertificate.Thumbprint)"
Write-Host "有效期至:  $($sig.SignerCertificate.NotAfter)"
Write-Host "==========================================================" -ForegroundColor Green

if ($sig.Status -eq "NotSigned" -or $sig.Status -eq "HashMismatch") {
    throw "签名校验未通过: $($sig.Status)"
}
