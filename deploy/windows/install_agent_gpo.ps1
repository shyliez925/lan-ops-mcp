<#
.SYNOPSIS
    Lan-Ops-MCP 端侧 Agent 企业 AD GPO / 内网软件分发安全加固部署脚本。

.DESCRIPTION
    适用于 Windows 10 LTSC / Windows 11 域内主机，以 NT AUTHORITY\SYSTEM 或本地管理员权限静默执行：
      1. 强制校验 -SourceShare（及 -CertShare）匹配允许的 UNC 共享白名单正则，拒绝任意路径或路径穿越
      2. 复制 ops-agent.exe 至临时落盘文件后，在替换正式程序与注册服务/计划任务前，强制调用
         Get-AuthenticodeSignature 校验 Status -eq 'Valid'、发布者证书指纹匹配 -ExpectedSignerThumbprint
         （以及可选的 -ExpectedBinarySha256）；任一失败立即删除临时文件并返回非零退出码
      3. 从按主机隔离的受限子目录（agents\<host_id>\）拉取 ca.crt / agent.crt / agent.key，
         落盘并收紧 NTFS ACL 后支持通过 -RemoveSourceKeyAfterInstall 清理源端私钥
      4. 对写入 agent.yaml 的 hub_url / host_id / dept / agent_token 执行严格 YAML 安全转义（防引号/换行注入）
      5. 记录关键安装事件到 Windows EventLog（Application / LanOpsAgentInstaller）与 PowerShell Transcript 便于取证

.NOTES
    【SMB 共享最小化 ACL 建议（短期私钥分发隔离）】
      - 对 \\fileserver.corp.local\Software\lan-ops-agent\certs\agents\<host_id>\ 目录关闭 NTFS 继承：
        * 仅授予该主机对应 AD 计算机账号（<DOMAIN>\<HOSTNAME>$）读取权限（若启用 -RemoveSourceKeyAfterInstall，
          仅对 agent.key 授予删除权限）与 PKI 管理员完全控制权限；
        * 显式移除 Domain Computers / Authenticated Users / Everyone 的列目录与读取权限；
        * 启用 SMB 3.1.1 传输加密（EncryptData=$true）与 SMB 签名。

    【中期 PKI 演进路径（消除私钥跨网传输）】
      - 建议中期迁移至企业 AD CS Auto-Enrollment 或 SCEP / EST (RFC 7030) 自动签发流程：
        由终端本地在 Windows CNG / TPM 中生成不可导出的私钥并提交 CSR，彻底消除私钥在文件共享落盘与传输。

.EXAMPLE
    # AD GPO 计算机启动脚本（推荐）
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "\\dc01.corp.local\NETLOGON\lan-ops\install_agent_gpo.ps1" `
        -HubUrl "wss://10.10.20.100:8443/ws/agent" `
        -SourceShare "\\fileserver.corp.local\Software\lan-ops-agent" `
        -AllowedShareRegex "^\\\\fileserver\.corp\.local\\Software\\lan-ops-agent(\\.*)?$" `
        -ExpectedSignerThumbprint "0123456789ABCDEF0123456789ABCDEF01234567" `
        -Dept "steel-informatization" `
        -RemoveSourceKeyAfterInstall

.EXAMPLE
    # 卸载清理
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\install_agent_gpo.ps1" -Uninstall
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$HubUrl = "wss://10.10.20.100:8443/ws/agent",

    [Parameter(Mandatory = $false)]
    [string]$SourceShare = "",

    [Parameter(Mandatory = $false)]
    [string]$CertShare = "",

    # 允许的 UNC 共享白名单正则（生产 GPO 建议进一步收窄到具体文件服务器 FQDN）
    [Parameter(Mandatory = $false)]
    [string]$AllowedShareRegex = '^\\\\[A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[A-Za-z0-9$_.-]+(\\[A-Za-z0-9._-]+)*\\?$',

    # 必须匹配的 Authenticode 发布者证书 SHA-1 指纹（40 位十六进制，安装模式必填）
    [Parameter(Mandatory = $false)]
    [string]$ExpectedSignerThumbprint = "",

    # 可选：ops-agent.exe 的预期 SHA-256 哈希（64 位十六进制）
    [Parameter(Mandatory = $false)]
    [string]$ExpectedBinarySha256 = "",

    # 可选：每台主机独立的 Agent 接入令牌（与 Hub 侧 agent_tokens.<host_id> 一致）
    [Parameter(Mandatory = $false)]
    [string]$AgentToken = "",

    [Parameter(Mandatory = $false)]
    [string]$InstallDir = "C:\Program Files\LanOpsAgent",

    [Parameter(Mandatory = $false)]
    [string]$DataDir = "C:\ProgramData\LanOpsAgent",

    [Parameter(Mandatory = $false)]
    [ValidateSet("ScheduledTask", "Service")]
    [string]$RunMode = "ScheduledTask",

    [Parameter(Mandatory = $false)]
    [string]$HostId = "",

    [Parameter(Mandatory = $false)]
    [string]$Dept = "general",

    # 本地私钥落盘并加固 ACL 后，清理共享目录中的源端 agent.key
    [Parameter(Mandatory = $false)]
    [switch]$RemoveSourceKeyAfterInstall,

    [Parameter(Mandatory = $false)]
    [switch]$KeepExistingConfig,

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TaskName          = "LanOpsAgent"
$ServiceName       = "LanOpsAgent"
$BinaryName        = "ops-agent.exe"
$EventLogName      = "Application"
$EventSource       = "LanOpsAgentInstaller"
$LogDir            = Join-Path $DataDir "logs"
$ConfigDir         = Join-Path $DataDir "config"
$CertDir           = Join-Path $DataDir "certs"
$InstallLog        = Join-Path $LogDir "gpo-install.log"
$TranscriptStarted = $false

function Initialize-ForensicLogging {
    if (-not (Test-Path $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
            New-EventLog -LogName $EventLogName -Source $EventSource -ErrorAction SilentlyContinue
        }
    } catch {
        # 无权注册事件源时不阻断主流程，仍继续写入本地日志与 Transcript
    }

    try {
        $transcriptPath = Join-Path $LogDir ("gpo-install-transcript-{0}.log" -f (Get-Date).ToString("yyyyMMdd-HHmmss"))
        Start-Transcript -Path $transcriptPath -Append -ErrorAction SilentlyContinue | Out-Null
        $script:TranscriptStarted = $true
    } catch {
        $script:TranscriptStarted = $false
    }
}

function Write-ForensicEvent {
    param(
        [ValidateSet("Information", "Warning", "Error")]
        [string]$EntryType,
        [int]$EventId,
        [string]$Message
    )
    try {
        if ([System.Diagnostics.EventLog]::SourceExists($EventSource)) {
            Write-EventLog -LogName $EventLogName -Source $EventSource -EntryType $EntryType -EventId $EventId -Message $Message -ErrorAction SilentlyContinue
        }
    } catch {
        # 忽略 EventLog 写入异常，避免覆盖真实业务错误
    }
}

function Write-Log {
    param(
        [string]$Level,
        [string]$Message,
        [int]$EventId = 1000
    )
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$ts] [$Level] $Message"
    if (-not (Test-Path $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    Add-Content -Path $InstallLog -Value $line -Encoding UTF8
    Write-Output $line

    $entryType = switch ($Level.ToUpperInvariant()) {
        "ERROR" { "Error" }
        "WARN"  { "Warning" }
        default { "Information" }
    }
    Write-ForensicEvent -EntryType $entryType -EventId $EventId -Message $Message
}

function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "此脚本需要以管理员或 NT AUTHORITY\SYSTEM 权限运行。"
    }
}

function Assert-AllowedUncShare {
    param(
        [string]$PathValue,
        [string]$ParamName
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "参数 -$ParamName 不能为空，必须提供符合白名单的 UNC 共享路径（例如 \\fileserver.corp.local\Software\lan-ops-agent）。"
    }
    $trimmed = $PathValue.Trim()
    if ($trimmed -match '[\r\n\0]' -or $trimmed -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "参数 -$ParamName 包含非法控制字符或路径穿越片段: $trimmed"
    }
    if ($trimmed -notmatch '^\\\\') {
        throw "参数 -$ParamName 必须为 UNC 共享路径（以 \\ 开头），已拒绝任意本地/相对路径: $trimmed"
    }
    if ($trimmed -notmatch $AllowedShareRegex) {
        throw "参数 -$ParamName 未通过 UNC 共享白名单正则校验 ($AllowedShareRegex): $trimmed"
    }
    return $trimmed.TrimEnd('\')
}

function Normalize-HexFingerprint {
    param(
        [string]$RawHex,
        [int]$ExpectedLength,
        [string]$ParamName
    )
    $clean = ($RawHex -replace '[\s:-]', '').ToUpperInvariant()
    if ($clean -notmatch "^[0-9A-F]{$ExpectedLength}$") {
        throw "参数 -$ParamName 格式非法，必须为 $ExpectedLength 位十六进制字符串。"
    }
    return $clean
}

function ConvertTo-YamlDoubleQuotedString {
    param(
        [AllowEmptyString()]
        [string]$Value,
        [string]$FieldName
    )
    if ($null -eq $Value) {
        $Value = ""
    }
    # 严禁配置标量中出现换行符、回车符或 NUL 字节，彻底阻断 YAML 键注入
    if ($Value -match '[\r\n\0]') {
        throw "配置字段 '$FieldName' 包含非法换行或空字符，已拒绝写入 agent.yaml。"
    }
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"').Replace("`t", '\t')
    return '"' + $escaped + '"'
}

function Test-AgentBinarySignature {
    param(
        [string]$FilePath,
        [string]$NormalizedThumbprint,
        [string]$NormalizedSha256
    )
    if (-not (Test-Path $FilePath)) {
        throw "待校验的二进制文件不存在: $FilePath"
    }

    $sig = Get-AuthenticodeSignature -FilePath $FilePath
    if ($null -eq $sig -or $sig.Status -ne "Valid") {
        $statusText = if ($null -ne $sig) { "$($sig.Status) ($($sig.StatusMessage))" } else { "NullSignature" }
        throw "Authenticode 签名校验失败: $statusText（仅允许 Status -eq 'Valid'）"
    }

    if ($null -eq $sig.SignerCertificate -or [string]::IsNullOrWhiteSpace($sig.SignerCertificate.Thumbprint)) {
        throw "Authenticode 签名缺少有效的 SignerCertificate 指纹信息。"
    }

    $actualThumbprint = ($sig.SignerCertificate.Thumbprint -replace '[\s:-]', '').ToUpperInvariant()
    if ($actualThumbprint -ne $NormalizedThumbprint) {
        throw "Authenticode 发布者证书指纹不匹配: 实际=$actualThumbprint, 预期=$NormalizedThumbprint"
    }

    $actualSha256 = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if (-not [string]::IsNullOrWhiteSpace($NormalizedSha256)) {
        if ($actualSha256 -ne $NormalizedSha256) {
            throw "ops-agent.exe SHA-256 哈希不匹配: 实际=$actualSha256, 预期=$NormalizedSha256"
        }
    }

    Write-Log "INFO" "Authenticode 签名与发布者指纹校验通过 (Subject=$($sig.SignerCertificate.Subject), Thumbprint=$actualThumbprint, SHA256=$actualSha256)" 1100
    return $actualSha256
}

function Stop-ExistingAgent {
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask -and $existingTask.State -eq "Running") {
        Write-Log "INFO" "正在停止运行中的计划任务: $TaskName" 1010
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
        Write-Log "INFO" "正在停止运行中的 Windows 服务: $ServiceName" 1011
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    Get-Process -Name "ops-agent" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Log "WARN" "终止残留进程 PID=$($_.Id)" 1012
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

function Set-StrictDirectoryAcl {
    param([string]$Path)
    # 移除继承权限，仅保留 SYSTEM 与 Administrators 完全控制，防止普通域用户读取 mTLS 私钥与 agent_token
    & icacls.exe $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" /T /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "加固目录 ACL 失败 ($Path)，icacls 退出码: $LASTEXITCODE"
    }
}

function Get-NormalizedHostId {
    $rawId = if (-not [string]::IsNullOrWhiteSpace($HostId)) {
        $HostId.Trim().ToLowerInvariant()
    } else {
        $env:COMPUTERNAME.Trim().ToLowerInvariant()
    }
    if ($rawId -notmatch '^[a-z0-9._-]+$' -or $rawId -eq '.' -or $rawId -eq '..') {
        throw "非法的 host_id: '$rawId'（仅允许小写字母、数字、点、短横线、下划线）"
    }
    return $rawId
}

function Invoke-Uninstall {
    Write-Log "INFO" "开始卸载 LanOpsAgent..." 1900
    Stop-ExistingAgent

    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Log "INFO" "已移除计划任务: $TaskName" 1901
    }

    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe delete $ServiceName | Out-Null
        Write-Log "INFO" "已移除 Windows 服务: $ServiceName" 1902
    }

    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Log "INFO" "已清理程序目录: $InstallDir" 1903
    }

    Write-Log "INFO" "卸载完成（日志与配置保留于 $DataDir，如需彻底清除请手动删除）。" 1904
}

$stagingBinary = $null

try {
    Assert-Administrator
    Initialize-ForensicLogging

    if ($Uninstall) {
        Invoke-Uninstall
        exit 0
    }

    # 0. 前置安全参数校验
    $validatedSourceShare = Assert-AllowedUncShare -PathValue $SourceShare -ParamName "SourceShare"
    $validatedCertShare = ""
    if (-not [string]::IsNullOrWhiteSpace($CertShare)) {
        $validatedCertShare = Assert-AllowedUncShare -PathValue $CertShare -ParamName "CertShare"
    }

    if ([string]::IsNullOrWhiteSpace($ExpectedSignerThumbprint)) {
        throw "安全基线要求必须指定 -ExpectedSignerThumbprint（发布者代码签名证书 SHA-1 指纹）。"
    }
    $normalizedThumbprint = Normalize-HexFingerprint -RawHex $ExpectedSignerThumbprint -ExpectedLength 40 -ParamName "ExpectedSignerThumbprint"

    $normalizedSha256 = ""
    if (-not [string]::IsNullOrWhiteSpace($ExpectedBinarySha256)) {
        $normalizedSha256 = Normalize-HexFingerprint -RawHex $ExpectedBinarySha256 -ExpectedLength 64 -ParamName "ExpectedBinarySha256"
    }

    if ($HubUrl -notmatch '^wss://') {
        throw "生产 GPO 部署强制要求 HubUrl 使用 wss:// 协议，已拒绝: $HubUrl"
    }

    $resolvedHostId = Get-NormalizedHostId
    Write-Log "INFO" "开始部署 LanOpsAgent (HostId=$resolvedHostId, Dept=$Dept, Mode=$RunMode, Hub=$HubUrl, SourceShare=$validatedSourceShare)" 1001

    # 1. 创建目录结构
    foreach ($dir in @($InstallDir, $DataDir, $LogDir, $ConfigDir, $CertDir)) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    # 2. 复制 ops-agent.exe 至临时文件并强制校验 Authenticode 签名与发布者指纹
    $sourceBinary = Join-Path $validatedSourceShare $BinaryName
    $targetBinary = Join-Path $InstallDir $BinaryName
    if (-not (Test-Path $sourceBinary)) {
        throw "未找到源程序文件: $sourceBinary"
    }

    $needCopy = $true
    if (Test-Path $targetBinary) {
        $srcHash = (Get-FileHash -Path $sourceBinary -Algorithm SHA256).Hash
        $dstHash = (Get-FileHash -Path $targetBinary -Algorithm SHA256).Hash
        if ($srcHash -eq $dstHash) {
            $needCopy = $false
            Write-Log "INFO" "本地 ops-agent.exe 哈希与源端一致 (SHA256=$dstHash)，执行本地二进制签名复检..." 1101
            Test-AgentBinarySignature -FilePath $targetBinary -NormalizedThumbprint $normalizedThumbprint -NormalizedSha256 $normalizedSha256 | Out-Null
        }
    }

    if ($needCopy) {
        $stagingBinary = Join-Path $InstallDir ("{0}.staging.{1}.tmp" -f $BinaryName, [guid]::NewGuid().ToString("N"))
        Copy-Item -Path $sourceBinary -Destination $stagingBinary -Force
        Write-Log "INFO" "已复制待校验二进制至临时路径: $stagingBinary" 1102

        try {
            Test-AgentBinarySignature -FilePath $stagingBinary -NormalizedThumbprint $normalizedThumbprint -NormalizedSha256 $normalizedSha256 | Out-Null
        } catch {
            if (Test-Path $stagingBinary) {
                Remove-Item -Path $stagingBinary -Force -ErrorAction SilentlyContinue
                Write-Log "ERROR" "签名/指纹校验失败，已立即删除临时文件: $stagingBinary" 1199
            }
            $stagingBinary = $null
            throw
        }

        Stop-ExistingAgent
        Move-Item -Path $stagingBinary -Destination $targetBinary -Force
        $stagingBinary = $null
        Write-Log "INFO" "签名校验通过，已原子替换程序文件至: $targetBinary" 1103
    }

    # 3. 从主机专属受限子目录（agents\<host_id>\）分发 mTLS 证书与私钥
    #    SMB 共享目录应仅授予 <DOMAIN>\<HOSTNAME>$ 对所属子目录的读取权限，禁止横向访问其他主机私钥。
    $certSourceRoot = if (-not [string]::IsNullOrWhiteSpace($validatedCertShare)) {
        $validatedCertShare
    } else {
        Join-Path $validatedSourceShare "certs\agents"
    }

    $hostIsolatedDirs = @(
        (Join-Path $certSourceRoot $resolvedHostId),
        (Join-Path (Join-Path $certSourceRoot "agents") $resolvedHostId)
    )
    $resolvedHostCertDir = $null
    foreach ($candidateDir in $hostIsolatedDirs) {
        if (Test-Path $candidateDir) {
            $resolvedHostCertDir = $candidateDir
            break
        }
    }

    $installedKeySourcePath = $null
    if ($null -ne $resolvedHostCertDir) {
        Write-Log "INFO" "发现主机专属隔离证书目录: $resolvedHostCertDir" 1200

        $caSrc  = Join-Path $resolvedHostCertDir "ca.crt"
        $crtSrc = Join-Path $resolvedHostCertDir "agent.crt"
        $keySrc = Join-Path $resolvedHostCertDir "agent.key"

        if (-not (Test-Path $caSrc)) {
            $fallbackCa = Join-Path $certSourceRoot "ca.crt"
            if (Test-Path $fallbackCa) { $caSrc = $fallbackCa }
        }

        if (Test-Path $caSrc) {
            Copy-Item -Path $caSrc -Destination (Join-Path $CertDir "ca.crt") -Force
            Write-Log "INFO" "已安装 CA 证书: $caSrc" 1201
        } else {
            Write-Log "WARN" "未在隔离目录发现 ca.crt: $resolvedHostCertDir" 1202
        }

        if (Test-Path $crtSrc) {
            Copy-Item -Path $crtSrc -Destination (Join-Path $CertDir "agent.crt") -Force
            Write-Log "INFO" "已安装客户端证书: $crtSrc" 1203
        } else {
            Write-Log "WARN" "未在隔离目录发现 agent.crt: $resolvedHostCertDir" 1204
        }

        if (Test-Path $keySrc) {
            Copy-Item -Path $keySrc -Destination (Join-Path $CertDir "agent.key") -Force
            $installedKeySourcePath = $keySrc
            Write-Log "INFO" "已安装客户端私钥至本地安全目录: $CertDir\agent.key" 1205
        } else {
            Write-Log "WARN" "未在隔离目录发现 agent.key: $resolvedHostCertDir（若此前已完成分发并清理可忽略）" 1206
        }

        # Hub Ed25519 capability public key. Without it the agent silently falls back to
        # legacy local-consent mode while a managed hub sends capability tokens, so every
        # RPC fails. Copy whichever form the cert generator produced.
        $pubB64Src = Join-Path $resolvedHostCertDir "hub_ed25519.pub.b64"
        $pubBinSrc = Join-Path $resolvedHostCertDir "hub_ed25519.pub"
        $hubPubDest = Join-Path $ConfigDir "hub_ed25519.pub"
        if (Test-Path $pubB64Src) {
            Copy-Item -Path $pubB64Src -Destination "$hubPubDest.b64" -Force
            Write-Log "INFO" "已安装 Hub Ed25519 公钥(base64): $pubB64Src" 1209
        } elseif (Test-Path $pubBinSrc) {
            Copy-Item -Path $pubBinSrc -Destination $hubPubDest -Force
            Write-Log "INFO" "已安装 Hub Ed25519 公钥: $pubBinSrc" 1210
        } else {
            Write-Log "WARN" "未发现 hub_ed25519.pub(.b64)：该 Agent 将回退到本地授权模式，与 managed 模式 Hub 不兼容" 1211
        }
    } else {
        Write-Log "WARN" "未发现主机专属隔离证书目录 ($certSourceRoot\$resolvedHostId)，请确认证书已预置或已切换至 SCEP/EST 自动签发" 1207
    }

    # 4. 生成或保留端侧配置 agent.yaml（所有动态字符串均做严格 YAML 安全转义）
    $configFile = Join-Path $ConfigDir "agent.yaml"
    if (-not ($KeepExistingConfig -and (Test-Path $configFile))) {
        $certDirPosix = $CertDir -replace '\\', '/'
        $logDirPosix  = $LogDir -replace '\\', '/'

        $yHubUrl     = ConvertTo-YamlDoubleQuotedString -Value $HubUrl -FieldName "hub_url"
        $yHostId     = ConvertTo-YamlDoubleQuotedString -Value $resolvedHostId -FieldName "host_id"
        $yDept       = ConvertTo-YamlDoubleQuotedString -Value $Dept -FieldName "dept"
        $yAgentToken = ConvertTo-YamlDoubleQuotedString -Value $AgentToken -FieldName "agent_token"
        $yCaCert     = ConvertTo-YamlDoubleQuotedString -Value "$certDirPosix/ca.crt" -FieldName "tls.ca_cert"
        $yClientCert = ConvertTo-YamlDoubleQuotedString -Value "$certDirPosix/agent.crt" -FieldName "tls.client_cert"
        $yClientKey  = ConvertTo-YamlDoubleQuotedString -Value "$certDirPosix/agent.key" -FieldName "tls.client_key"
        $yOpsLog     = ConvertTo-YamlDoubleQuotedString -Value "$logDirPosix/ops-agent.log" -FieldName "log_paths.ops_agent"

        # Emit hub_ed25519_public_key only when the public key was actually staged; the
        # agent switches to managed (capability-token) mode purely from this setting.
        $hubPubLine = ""
        if ($hubPubDest -and (Test-Path $hubPubDest)) {
            $yamlHubPub = ConvertTo-YamlDoubleQuotedString -Value ($hubPubDest -replace '\\', '/') -FieldName "hub_ed25519_public_key"
            $hubPubLine = "hub_ed25519_public_key: $yamlHubPub`n"
        } elseif ($hubPubDest -and (Test-Path "$hubPubDest.b64")) {
            $yamlHubPub = ConvertTo-YamlDoubleQuotedString -Value ("$hubPubDest.b64" -replace '\\', '/') -FieldName "hub_ed25519_public_key"
            $hubPubLine = "hub_ed25519_public_key: $yamlHubPub`n"
        }

        $yamlContent = @"
# Auto-generated by install_agent_gpo.ps1 at $((Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK"))
hub_url: $yHubUrl
host_id: $yHostId
dept: $yDept
agent_token: $yAgentToken
$hubPubLine
local_control_addr: "127.0.0.1:19876"
heartbeat_interval_sec: 30
session_ttl_minutes: 15

tls:
  ca_cert: $yCaCert
  client_cert: $yClientCert
  client_key: $yClientKey
  insecure_skip_verify: false

log_paths:
  erp_client: "C:/ProgramData/CorpERP/logs"
  mes_terminal: "C:/MES/Client/logs"
  mes_serial: "C:/ProgramData/MESSerialCollector/logs/serial.log"
  oa_helper: "C:/ProgramData/CorpOA/logs/app.log"
  oracle_net: "C:/app/oracle/product/19.0.0/client_1/network/log/sqlnet.log"
  print_agent: "C:/ProgramData/LanPrintAgent/logs/print.log"
  ops_agent: $yOpsLog

config_paths:
  erp_ini: "C:/ProgramData/CorpERP/config/client.ini"
  mes_terminal_json: "C:/MES/Client/config/terminal.json"
  oa_settings_json: "C:/ProgramData/CorpOA/config/settings.json"
  oracle_tnsnames: "C:/app/oracle/product/19.0.0/client_1/network/admin/tnsnames.ora"
  print_agent_ini: "C:/ProgramData/LanPrintAgent/config/printer.ini"

allowed_services:
  - "Spooler"
  - "erp-client-svc"
  - "mes-agent"
  - "MESSerialCollector"
  - "oa-sync"
  - "lan-print-svc"

allowed_cache_dirs:
  erp: "C:/ProgramData/CorpERP/cache"
  mes: "C:/MES/Client/cache"
  oa: "C:/ProgramData/CorpOA/cache"
  chrome_webview: "C:/ProgramData/CorpOA/EBWebView/Default/Cache"
"@
        Set-Content -Path $configFile -Value $yamlContent -Encoding UTF8
        Write-Log "INFO" "已安全写入端侧配置: $configFile" 1300
    } else {
        Write-Log "INFO" "保留已有配置文件: $configFile" 1301
    }

    # 5. 收紧证书与配置目录 NTFS 权限（仅 SYSTEM 与 Administrators）
    Set-StrictDirectoryAcl -Path $CertDir
    Set-StrictDirectoryAcl -Path $ConfigDir
    Write-Log "INFO" "已加固 $CertDir 与 $ConfigDir 目录 NTFS 权限" 1302

    # 5.1 可选：本地私钥落盘并完成 ACL 加固后，清理共享源端 agent.key
    if ($RemoveSourceKeyAfterInstall -and $null -ne $installedKeySourcePath) {
        $localKeyPath = Join-Path $CertDir "agent.key"
        if ((Test-Path $localKeyPath) -and ((Get-Item $localKeyPath).Length -gt 0)) {
            try {
                Remove-Item -Path $installedKeySourcePath -Force
                Write-Log "INFO" "已完成源端私钥清理 (-RemoveSourceKeyAfterInstall): $installedKeySourcePath" 1208
            } catch {
                Write-Log "WARN" "源端私钥清理失败（请检查 SMB/NTFS 删除权限）: $installedKeySourcePath - $($_.Exception.Message)" 1209
            }
        }
    }

    # 6. 注册常驻运行方式并启动（此时已完成二进制 Authenticode 签名与指纹校验）
    $agentArgs = "-config `"$configFile`""
    if ($RunMode -eq "ScheduledTask") {
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            & sc.exe delete $ServiceName | Out-Null
        }

        $action    = New-ScheduledTaskAction -Execute $targetBinary -Argument $agentArgs -WorkingDirectory $InstallDir
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries `
            -StartWhenAvailable `
            -RestartCount 3 `
            -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit (New-TimeSpan -Days 0) `
            -MultipleInstances IgnoreNew

        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Description "Lan-Ops-MCP Intranet AI Operations Edge Agent" `
            -Force | Out-Null

        Start-ScheduledTask -TaskName $TaskName
        Write-Log "INFO" "已注册并启动开机计划任务: $TaskName" 1400
    } else {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }

        $binPathCmd = "`"$targetBinary`" $agentArgs"
        if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
            & sc.exe create $ServiceName binPath= $binPathCmd start= auto DisplayName= "Lan-Ops-MCP Edge Agent" | Out-Null
            & sc.exe description $ServiceName "Lan-Ops-MCP Intranet AI Operations Edge Agent" | Out-Null
            & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
        } else {
            & sc.exe config $ServiceName binPath= $binPathCmd start= auto | Out-Null
        }

        Start-Service -Name $ServiceName
        Write-Log "INFO" "已注册并启动 Windows 服务: $ServiceName" 1401
    }

    Write-Log "INFO" "LanOpsAgent 部署成功。" 1500
    exit 0
}
catch {
    if ($null -ne $stagingBinary -and (Test-Path $stagingBinary)) {
        Remove-Item -Path $stagingBinary -Force -ErrorAction SilentlyContinue
    }
    Write-Log "ERROR" "部署失败: $($_.Exception.Message)" 1999
    exit 1
}
finally {
    if ($TranscriptStarted) {
        try { Stop-Transcript | Out-Null } catch {}
    }
}
