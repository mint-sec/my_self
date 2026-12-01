<#
start.ps1 —— 可疑链接风险分析智能体：一键启动脚本

用法（项目根目录执行）：
    .\start.ps1               默认 8000 端口启动（本地模式，无需登录）
    .\start.ps1 -Auth         认证模式（登录/注册 + 体验额度，模拟公网部署体验）
    .\start.ps1 -Port 8001    指定端口
    .\start.ps1 -Restart      端口被旧实例占用时直接停旧再启新（不询问）
    .\start.ps1 -NoProxy      不设置代理（境外源不可用，国内被动信号仍可用）

脚本行为：
    1) 检查 .venv 虚拟环境；
    2) 检测 Clash（127.0.0.1:7890）：在线则设置代理环境变量（境外情报源
       DeepSeek / VirusTotal / urlscan 需要）；离线则跳过并提示（阿里 DoH、
       RDAP 直连等国内链路仍可用）；
    3) 检查端口占用：被占用时询问处理（或用 -Restart 直接接管）；
    4) 前台启动服务，日志输出到本窗口，Ctrl+C 停止。

-Auth 模式说明：
    首次运行自动生成演示密钥（MASTER_KEY/JWT_SECRET/管理员账号），存于
    .temp\demo-auth.env（已 git 忽略；删除该文件即重置全部账号）；
    后续运行复用同一密钥——MASTER_KEY 换了会导致已注册用户的密钥报废。

停止服务：在脚本运行窗口按 Ctrl+C（或直接关闭窗口）。
#>
param(
    [int]$Port = 8000,
    [switch]$Restart,
    [switch]$NoProxy,
    [switch]$Auth
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Step { param($m) Write-Host $m -ForegroundColor Cyan }
function Ok   { param($m) Write-Host $m -ForegroundColor Green }
function Warn { param($m) Write-Host $m -ForegroundColor Yellow }
function Err  { param($m) Write-Host $m -ForegroundColor Red }

# ---------- 1. 虚拟环境 ----------
Step '[1/4] 检查虚拟环境...'
$py = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $py)) {
    Err "未找到 $py"
    Write-Host '首次使用请先执行：'
    Write-Host '    python -m venv .venv'
    Write-Host '    .venv\Scripts\python -m pip install -r requirements.txt'
    exit 1
}
Ok '虚拟环境就绪'

# ---------- 2. 网络代理（境外情报源依赖） ----------
Step '[2/4] 检查网络代理...'
if ($NoProxy) {
    Warn '已指定 -NoProxy：DeepSeek / VirusTotal / urlscan 等境外源将不可用'
    Warn '本地威胁库、域名特征与国内被动信号（阿里 DoH / RDAP 直连）仍可用'
} else {
    $clash = Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue
    if ($clash) {
        $env:HTTP_PROXY  = 'http://127.0.0.1:7890'
        $env:HTTPS_PROXY = 'http://127.0.0.1:7890'
        $env:NO_PROXY    = 'localhost,127.0.0.1'
        Ok '代理已设置（检测到 Clash 在线：127.0.0.1:7890）'
    } else {
        Warn '未检测到 Clash（127.0.0.1:7890），本次不设置代理'
        Warn '境外源（DeepSeek / VirusTotal / urlscan）将查询失败；国内被动信号仍可用'
        Warn '如需完整功能：先启动 Clash，再重新运行本脚本'
    }
}

# ---------- 3. 端口检查 ----------
Step "[3/4] 检查端口 $Port ..."
$conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($conn) {
    $oldPid = [int]$conn.OwningProcess
    $oldProc = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
    $oldName = if ($oldProc) { $oldProc.ProcessName } else { '未知进程' }
    if (-not $Restart) {
        Warn "端口 $Port 已被占用：$oldName（PID $oldPid）"
        $answer = Read-Host '停止旧实例并启动新服务？(Y=停止重启 / 直接回车或其他键=保留旧服务退出)'
        if ($answer -notmatch '^[Yy]') {
            Ok "保留现有服务：直接访问 http://127.0.0.1:$Port 即可"
            exit 0
        }
    } else {
        Warn "端口 $Port 被 $oldName（PID $oldPid）占用，-Restart：停止旧实例..."
    }
    taskkill.exe /PID $oldPid /T /F | Out-Null
    Start-Sleep -Seconds 2
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
        Err "端口 $Port 仍被占用，请手动排查：netstat -ano | findstr :$Port"
        exit 1
    }
    Ok '旧实例已停止'
} else {
    Ok "端口 $Port 空闲"
}

# ---------- 4. 认证模式（-Auth）：演示密钥管理 ----------
$authEnvFile = Join-Path $PSScriptRoot '.temp\demo-auth.env'
if ($Auth) {
    Step '[auth] 认证模式：准备演示密钥...'
    New-Item -ItemType Directory -Path (Split-Path $authEnvFile) -Force | Out-Null
    if (Test-Path -LiteralPath $authEnvFile) {
        Get-Content -LiteralPath $authEnvFile | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2 -and $kv[0]) { Set-Item -Path "env:$($kv[0])" -Value $kv[1] }
        }
        Ok '复用已生成的演示密钥（.temp\demo-auth.env）'
    } else {
        # 首次生成：MASTER_KEY 用应用内生成器，JWT_SECRET 用随机 hex
        $masterKey = & $py -c "from app.crypto import generate_master_key as g; print(g())"
        $jwtSecret = -join ((48..57) + (97..122) | Get-Random -Count 48 | ForEach-Object { [char]$_ })
        $adminPass = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 12 | ForEach-Object { [char]$_ })
        @(
            "AUTH_ENABLED=1",
            "MASTER_KEY=$masterKey",
            "JWT_SECRET=$jwtSecret",
            "ADMIN_USERNAME=admin",
            "ADMIN_PASSWORD=$adminPass"
        ) | Set-Content -LiteralPath $authEnvFile -Encoding ASCII
        Set-Item -Path 'env:AUTH_ENABLED' -Value '1'
        Set-Item -Path 'env:MASTER_KEY' -Value $masterKey
        Set-Item -Path 'env:JWT_SECRET' -Value $jwtSecret
        Set-Item -Path 'env:ADMIN_USERNAME' -Value 'admin'
        Set-Item -Path 'env:ADMIN_PASSWORD' -Value $adminPass
        Ok '已生成演示密钥并保存到 .temp\demo-auth.env'
        Write-Host ''
        Write-Host '  ┌─ 演示管理员账号 ─────────────────────────' -ForegroundColor Magenta
        Write-Host '  │ 用户名: admin' -ForegroundColor Magenta
        Write-Host "  │ 密　码: $adminPass" -ForegroundColor Magenta
        Write-Host '  │ （也可直接在页面注册新账号体验用户流程）' -ForegroundColor Magenta
        Write-Host '  └────────────────────────────────────' -ForegroundColor Magenta
        Write-Host ''
    }
} else {
    Set-Item -Path 'env:AUTH_ENABLED' -Value '0'
}

# ---------- 5. 启动服务 ----------
Step '[4/4] 启动服务（前台运行，Ctrl+C 停止）...'
Write-Host ''
Write-Host '================================================' -ForegroundColor DarkCyan
Ok  "  检测页面：http://127.0.0.1:$Port"
Write-Host "  API 文档：http://127.0.0.1:$Port/docs"
Write-Host "  健康检查：http://127.0.0.1:$Port/api/health"
if ($Auth) {
    Write-Host "  模　　式：认证（登录/注册 + 体验额度）" -ForegroundColor Magenta
} else {
    Write-Host "  模　　式：本地（免登录）—— 加 -Auth 可体验登录与额度" -ForegroundColor DarkCyan
}
Write-Host '================================================' -ForegroundColor DarkCyan
Write-Host ''
Write-Host '说明：威胁库已有数据时秒级启动；首次冷启动会自动拉取 OpenPhish 种子（需代理在线）。'
Write-Host ''

& $py -m uvicorn 'app.main:app' --host 127.0.0.1 --port $Port
