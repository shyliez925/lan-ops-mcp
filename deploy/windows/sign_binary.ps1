<#
.SYNOPSIS
    使用企业内部 CA 签发的代码签名证书对 ops-agent.exe 执行 Authenticode 签名（安全加固版）。

.DESCRIPTION
    在企业内网环境中，未签名的 Go/Rust/C# 可执行文件在通过 AD GPO 批量下发时，
    容易触发 Windows Defender SmartScreen 拦截或终端 EDR 误报。
    本脚本支持三种签名方式，并严格遵守以下安全基线：
      1. 优先使用已导入本机证书存储区的代码签名证书（-CertThumbprint，兼容别名 -Thumbprint）
      2. 使用企业 CA 签发的 .pfx 证书文件（-PfxPath）时，严禁通过 /p 将明文密码传给 signtool.exe
         命令行参数（防止在进程 argv / Sysmon / 审计日志中泄露密码）；改为将 PFX 临时导入当前用户
         内存/证书存储区后按 /sha1 签名，并在 finally 中立即卸载清理临时证书
      3. 测试环境生成自签名代码签名证书（-CreateTestCert）
      4. 签名与最终验签仅接受 Status -eq 'Valid'，彻底拒绝 UnknownError / NotTrusted / Revoked / Expired

    默认适配离线/内网环境：仅当传入 -TimestampUrl 且未指定 -Offline 时附加时间戳。

.EXAMPLE
    # 推荐：使用 Windows 证书存储区中已导入的企业代码签名证书签名
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -CertThumbprint "A1B2C3D4E5F6..." -Offline

.EXAMPLE
    # 使用企业内网 CA 签发的 PFX 文件离线签名（交互式安全输入密码，不暴露于进程 argv）
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -PfxPath ".\corp-codesign.pfx" -Offline

.EXAMPLE
    # 实验室环境生成自签名代码签名证书并签名（需将导出的 .cer 通过 GPO 下发到受信任根/发布者）
    .\sign_binary.ps1 -BinaryPath ".\ops-agent.exe" -CreateTestCert -Offline
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $false)]
    [Alias("Thumbprint")]
    [string]$CertThumbprint = "",

    [Parameter(Mandatory = $false)]
    [string]$PfxPath = "",

    [Parameter(Mandatory = $false)]
    [SecureString]$PfxPassword,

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

function Get-PfxSecurePassword {
    if ($null -ne $PfxPassword) {
        return $PfxPassword
    }
    if (-not [string]::IsNullOrEmpty($env:CODESIGN_PFX_PASSWORD)) {
        return (ConvertTo-SecureString -String $env:CODESIGN_PFX_PASSWORD -AsPlainText -Force)
    }
    return (Read-Host -Prompt "请输入 PFX 证书密码（不会在命令行参数中暴露）" -AsSecureString)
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

    $CertThumbprint = $cert.Thumbprint
    $cerOut = Join-Path (Split-Path $ResolvedBinary -Parent) "lan-ops-codesign-public.cer"
    Export-Certificate -Cert $cert -FilePath $cerOut -Force | Out-Null
    Write-Host "[OK]   测试证书已创建 (Thumbprint=$CertThumbprint)" -ForegroundColor Green
    Write-Host "[TIP]  请先将 $cerOut 导入本机及终端的 [受信任的根证书颁发机构] 与 [受信任的发布者]，否则终检 Valid 校验将拒绝通过。" -ForegroundColor Yellow
}

if ([string]::IsNullOrWhiteSpace($PfxPath) -and [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    throw "请至少指定 -CertThumbprint、-PfxPath 或 -CreateTestCert 之一（生产推荐 -CertThumbprint）。"
}

$NormalizedThumbprint = ""
if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
    $NormalizedThumbprint = ($CertThumbprint -replace '[\s:-]', '').ToUpperInvariant()
    if ($NormalizedThumbprint -notmatch '^[0-9A-F]{40}$') {
        throw "非法的证书指纹格式 (-CertThumbprint): $CertThumbprint"
    }
}

# 2. 执行 Authenticode 签名（绝不在进程命令行 argv 暴露任何密码）
$signTool = Find-SignTool
$useTimestamp = (-not $Offline) -and (-not [string]::IsNullOrWhiteSpace($TimestampUrl))
$tempStore = $null
$tempImportedCert = $null
$memoryCertObj = $null

try {
    if ($signTool) {
        Write-Host "[INFO] 检测到 signtool.exe: $signTool" -ForegroundColor Cyan
        $argsList = @("sign", "/fd", "SHA256", "/v")
        $effectiveThumbprint = $NormalizedThumbprint
        $effectiveStoreLocation = $StoreLocation

        if ([string]::IsNullOrWhiteSpace($effectiveThumbprint) -and (-not [string]::IsNullOrWhiteSpace($PfxPath))) {
            if (-not (Test-Path $PfxPath)) {
                throw "PFX 证书文件不存在: $PfxPath"
            }
            $resolvedPfx = (Resolve-Path $PfxPath).Path
            $securePwd = Get-PfxSecurePassword

            # 将 PFX 临时导入 CurrentUser\My，按 /sha1 调用 signtool，彻底避免 /p 明文密码进入 argv
            $keyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
            $tempImportedCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
                $resolvedPfx,
                $securePwd,
                $keyFlags
            )
            $tempStore = New-Object System.Security.Cryptography.X509Certificates.X509Store(
                [System.Security.Cryptography.X509Certificates.StoreName]::My,
                [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
            )
            $tempStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $tempStore.Add($tempImportedCert)
            $effectiveThumbprint = $tempImportedCert.Thumbprint.ToUpperInvariant()
            $effectiveStoreLocation = "CurrentUser"
            Write-Host "[INFO] 已将 PFX 临时加载至 CurrentUser\My (Thumbprint=$effectiveThumbprint)，签名完成后将自动清理。" -ForegroundColor Cyan
        }

        $argsList += @("/sha1", $effectiveThumbprint)
        if ($effectiveStoreLocation -eq "LocalMachine") {
            $argsList += "/sm"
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
        if (-not [string]::IsNullOrWhiteSpace($NormalizedThumbprint)) {
            $memoryCertObj = Get-Item "Cert:\$StoreLocation\My\$NormalizedThumbprint" -ErrorAction Stop
        } else {
            if (-not (Test-Path $PfxPath)) {
                throw "PFX 证书文件不存在: $PfxPath"
            }
            $securePwd = Get-PfxSecurePassword
            $memoryCertObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
                (Resolve-Path $PfxPath).Path,
                $securePwd,
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
            )
        }

        $signParams = @{
            FilePath      = $ResolvedBinary
            Certificate   = $memoryCertObj
            HashAlgorithm = "SHA256"
        }
        if ($useTimestamp) {
            $signParams["TimestampServer"] = $TimestampUrl
        }

        $result = Set-AuthenticodeSignature @signParams
        if ($result.Status -ne "Valid") {
            throw "Set-AuthenticodeSignature 验签未通过: $($result.Status) - $($result.StatusMessage)（仅允许 Status -eq 'Valid'）"
        }
    }
}
finally {
    # 立即清理临时导入的 PFX 证书与内存对象
    if ($null -ne $tempStore -and $null -ne $tempImportedCert) {
        try {
            $tempStore.Remove($tempImportedCert)
            Write-Host "[INFO] 已从 CurrentUser\My 清理临时导入的代码签名证书。" -ForegroundColor DarkGray
        } catch {
            Write-Warning "清理临时证书失败，请手动检查 Cert:\CurrentUser\My\$($tempImportedCert.Thumbprint): $($_.Exception.Message)"
        }
    }
    if ($null -ne $tempStore) {
        $tempStore.Close()
        $tempStore.Dispose()
    }
    if ($null -ne $tempImportedCert) {
        $tempImportedCert.Reset()
        $tempImportedCert.Dispose()
    }
    if ($null -ne $memoryCertObj -and [string]::IsNullOrWhiteSpace($NormalizedThumbprint)) {
        $memoryCertObj.Reset()
        $memoryCertObj.Dispose()
    }
}

# 3. 严格终检与验签：仅接受 Status -eq 'Valid'
$sig = Get-AuthenticodeSignature -FilePath $ResolvedBinary
$signerSubject    = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "<none>" }
$signerThumbprint = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { "<none>" }
$signerNotAfter   = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.NotAfter } else { "<none>" }

Write-Host ""
Write-Host "================ Authenticode 签名校验结果 ================" -ForegroundColor Green
Write-Host "文件:      $ResolvedBinary"
Write-Host "状态:      $($sig.Status) ($($sig.StatusMessage))"
Write-Host "签发主体:  $signerSubject"
Write-Host "指纹:      $signerThumbprint"
Write-Host "有效期至:  $signerNotAfter"
Write-Host "==========================================================" -ForegroundColor Green

if ($sig.Status -ne "Valid") {
    throw "最终 Authenticode 签名校验未通过: $($sig.Status) - $($sig.StatusMessage)（仅接受 Valid，拒绝 UnknownError/NotTrusted/Revoked/Expired）"
}
