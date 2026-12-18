<#
.SYNOPSIS
    Lan-Ops-MCP 端侧 Agent 企业 AD GPO / 内网软件分发静默部署脚本。

.DESCRIPTION
    适用于 Windows 10 LTSC / Windows 11 域内或工作组主机，以 NT AUTHORITY\SYSTEM
    或本地管理员权限静默执行：
      1. 从内网共享目录或本地目录拉取 ops-agent.exe 与 mTLS 证书（校验 SHA-256 增量更新）
      2. 自动读取本机主机名（COMPUTERNAME）生成与 agent/internal/config/config.go 完全对齐的 agent.yaml
      3. 收紧证书与配置目录的 NTFS 权限（仅 SYSTEM 与 Administrators 可读）
      4. 注册为 Windows 开机自启计划任务（默认）或原生 Windows 服务，并立即拉起

.EXAMPLE
    # AD GPO 计算机启动脚本（推荐）
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "\\dc01.corp.local\NETLOGON\lan-ops\install_agent_gpo.ps1" `
        -HubUrl "wss://10.10.20.100:8443/ws/agent" `
        -SourceShare "\\fileserver.corp.local\Software\lan-ops-agent" `
        -Dept "steel-informatization"

.EXAMPLE
    # 卸载清理
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\install_agent_gpo.ps1" -Uninstall
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$HubUrl = "wss://10.10.20.100:8443/ws/agent",

    [Parameter(Mandatory = $false)]
    [string]$SourceShare = $PSScriptRoot,

    [Parameter(Mandatory = $false)]
    [string]$CertShare = "",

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

    [Parameter(Mandatory = $false)]
    [switch]$KeepExistingConfig,

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$TaskName    = "LanOpsAgent"
$ServiceName = "LanOpsAgent"
$BinaryName  = "ops-agent.exe"
$LogDir      = Join-Path $DataDir "logs"
$ConfigDir   = Join-Path $DataDir "config"
$CertDir     = Join-Path $DataDir "certs"
$InstallLog  = Join-Path $LogDir "gpo-install.log"

function Write-Log {
    param([string]$Level, [string]$Message)
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$ts] [$Level] $Message"
    if (-not (Test-Path $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    Add-Content -Path $InstallLog -Value $line -Encoding UTF8
    Write-Output $line
}

function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "此脚本需要以管理员或 NT AUTHORITY\SYSTEM 权限运行。"
    }
}

function Stop-ExistingAgent {
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask -and $existingTask.State -eq "Running") {
        Write-Log "INFO" "正在停止运行中的计划任务: $TaskName"
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
        Write-Log "INFO" "正在停止运行中的 Windows 服务: $ServiceName"
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    Get-Process -Name "ops-agent" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Log "WARN" "终止残留进程 PID=$($_.Id)"
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

function Set-StrictDirectoryAcl {
    param([string]$Path)
    # 移除继承权限，仅保留 SYSTEM 与 Administrators 完全控制，防止普通域用户读取 mTLS 私钥
    & icacls.exe $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" /T /Q | Out-Null
}

function Get-NormalizedHostId {
    if (-not [string]::IsNullOrWhiteSpace($HostId)) {
        return $HostId.Trim().ToLowerInvariant()
    }
    return $env:COMPUTERNAME.Trim().ToLowerInvariant()
}

function Invoke-Uninstall {
    Write-Log "INFO" "开始卸载 LanOpsAgent..."
    Stop-ExistingAgent

    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Log "INFO" "已移除计划任务: $TaskName"
    }

    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe delete $ServiceName | Out-Null
        Write-Log "INFO" "已移除 Windows 服务: $ServiceName"
    }

    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Log "INFO" "已清理程序目录: $InstallDir"
    }

    Write-Log "INFO" "卸载完成（日志与配置保留于 $DataDir，如需彻底清除请手动删除）。"
}

try {
    Assert-Administrator

    if ($Uninstall) {
        Invoke-Uninstall
        exit 0
    }

    $resolvedHostId = Get-NormalizedHostId
    Write-Log "INFO" "开始部署 LanOpsAgent (HostId=$resolvedHostId, Dept=$Dept, Mode=$RunMode, Hub=$HubUrl)"

    # 1. 创建目录结构
    foreach ($dir in @($InstallDir, $DataDir, $LogDir, $ConfigDir, $CertDir)) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }

    # 2. 校验并增量复制 ops-agent.exe
    $sourceBinary = Join-Path $SourceShare $BinaryName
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
            Write-Log "INFO" "本地 ops-agent.exe 已是最新版本 (SHA256=$dstHash)"
        }
    }

    if ($needCopy) {
        Stop-ExistingAgent
        Copy-Item -Path $sourceBinary -Destination $targetBinary -Force
        Write-Log "INFO" "已更新程序文件至: $targetBinary"
    }

    # 3. 分发 mTLS 证书（优先按 host_id 命名或子目录匹配）
    $certSourceRoot = if ([string]::IsNullOrWhiteSpace($CertShare)) { Join-Path $SourceShare "certs" } else { $CertShare }
    if (Test-Path $certSourceRoot) {
        $caSrc = Join-Path $certSourceRoot "ca.crt"
        if (Test-Path $caSrc) {
            Copy-Item -Path $caSrc -Destination (Join-Path $CertDir "ca.crt") -Force
        }

        $candidateCrtPaths = @(
            (Join-Path $certSourceRoot "agent-$resolvedHostId.crt"),
            (Join-Path (Join-Path $certSourceRoot $resolvedHostId) "agent.crt")
        )
        $candidateKeyPaths = @(
            (Join-Path $certSourceRoot "agent-$resolvedHostId.key"),
            (Join-Path (Join-Path $certSourceRoot $resolvedHostId) "agent.key")
        )

        foreach ($p in $candidateCrtPaths) {
            if (Test-Path $p) {
                Copy-Item -Path $p -Destination (Join-Path $CertDir "agent.crt") -Force
                Write-Log "INFO" "已安装客户端证书: $p"
                break
            }
        }
        foreach ($p in $candidateKeyPaths) {
            if (Test-Path $p) {
                Copy-Item -Path $p -Destination (Join-Path $CertDir "agent.key") -Force
                Write-Log "INFO" "已安装客户端私钥: $p"
                break
            }
        }
    } else {
        Write-Log "WARN" "未发现证书分发目录: $certSourceRoot（请确认已手动放置证书至 $CertDir）"
    }

    # 4. 生成或保留端侧配置 agent.yaml（严格对齐 agent/internal/config/config.go）
    $configFile = Join-Path $ConfigDir "agent.yaml"
    if (-not ($KeepExistingConfig -and (Test-Path $configFile))) {
        $certDirPosix = $CertDir -replace '\\', '/'
        $logDirPosix  = $LogDir -replace '\\', '/'
        $yamlContent = @"
# Auto-generated by install_agent_gpo.ps1 at $((Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK"))
hub_url: "$HubUrl"
host_id: "$resolvedHostId"
dept: "$Dept"
local_control_addr: "127.0.0.1:19876"
heartbeat_interval_sec: 30
session_ttl_minutes: 15

tls:
  ca_cert: "$certDirPosix/ca.crt"
  client_cert: "$certDirPosix/agent.crt"
  client_key: "$certDirPosix/agent.key"
  insecure_skip_verify: false

log_paths:
  erp_client: "C:/ProgramData/CorpERP/logs"
  mes_terminal: "C:/MES/Client/logs"
  mes_serial: "C:/ProgramData/MESSerialCollector/logs/serial.log"
  oa_helper: "C:/ProgramData/CorpOA/logs/app.log"
  oracle_net: "C:/app/oracle/product/19.0.0/client_1/network/log/sqlnet.log"
  print_agent: "C:/ProgramData/LanPrintAgent/logs/print.log"
  ops_agent: "$logDirPosix/ops-agent.log"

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
        Write-Log "INFO" "已写入端侧配置: $configFile"
    } else {
        Write-Log "INFO" "保留已有配置文件: $configFile"
    }

    # 5. 收紧证书与配置目录权限
    Set-StrictDirectoryAcl -Path $CertDir
    Set-StrictDirectoryAcl -Path $ConfigDir
    Write-Log "INFO" "已加固 $CertDir 与 $ConfigDir 目录 NTFS 权限"

    # 6. 注册常驻运行方式并启动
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
        Write-Log "INFO" "已注册并启动开机计划任务: $TaskName"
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
        Write-Log "INFO" "已注册并启动 Windows 服务: $ServiceName"
    }

    Write-Log "INFO" "LanOpsAgent 部署成功。"
    exit 0
}
catch {
    Write-Log "ERROR" "部署失败: $($_.Exception.Message)"
    exit 1
}
