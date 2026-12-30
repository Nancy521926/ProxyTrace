<#
  一键检测.ps1 —— 代理/翻墙工具痕迹一键全检（只读取证）

  适用场景：在目标电脑上检查「是否安装过 / 正在使用」Clash、mihomo、v2rayN、
            sing-box、Shadowsocks、Nekoray、Netch、Proxifier、Hysteria、Lantern、Psiphon、
            自由门、无界 等代理/翻墙工具的痕迹。

  检测内容（17 项，全部只读，不修改任何设置）：
    1.  正在运行的代理进程
    2.  系统代理设置 WinINET（浏览器用的那套：开关/地址/PAC/局域网勾选位）
    3.  WinHTTP 代理（程序用的那套）
    4.  代理环境变量（HTTP_PROXY 等）
    5.  网卡 DNS（198.18.x.x / 127.0.0.1 残留）
    6.  路由表（默认路由 + 198.18 fake-ip 残留）
    7.  网络适配器（TUN/TAP 虚拟网卡，含已禁用/幽灵设备）
    8.  hosts 文件可疑记录
    9.  已安装程序（注册表卸载项，32/64 位 + 当前用户）
    10. 自启动项（Run/RunOnce 注册表 + 启动文件夹）
    11. 服务与驱动（含已停止的）
    12. 计划任务
    13. Prefetch 执行历史（需管理员权限）
    14. 快捷方式与最近使用记录
    15. 常见安装/配置目录（含各磁盘根目录的便携版）
    16. 下载目录里的代理工具安装包
    17. 连通性（网页能否打开）

  性能：6 个慢查询（网卡DNS / 路由 / 虚拟网卡 / 服务 / 计划任务 / 快捷方式）
        放到后台 job 并行跑，总耗时约 5～10 秒（v1 串行要 15～40 秒）。

  输出：屏幕结果 + 报告文件，报告自动保存到本脚本所在目录的
        「检测记录\计算机名-时间.txt」，插回 U 盘即可归档。

  用法：双击同目录 一键检测.bat（可选用管理员权限运行）
       或 powershell -ExecutionPolicy Bypass -File 一键检测.ps1
#>

$ErrorActionPreference = 'SilentlyContinue'

try {
    $wid = [Security.Principal.WindowsIdentity]::GetCurrent()
    $IsAdmin = (New-Object Security.Principal.WindowsPrincipal($wid)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $IsAdmin = $false }

$script:Out = New-Object System.Collections.ArrayList
$script:Hits = 0
$script:StrongHits = 0

function P { param([string]$s = '', [string]$c = 'Gray')
    Write-Host $s -ForegroundColor $c; [void]$script:Out.Add($s) }
function Head { param([string]$t) P ''; P ('=== ' + $t + ' ===') 'Cyan' }
function Ok { param([string]$t) P ('  [OK] ' + $t) 'Green' }
function Hit { param([string]$t, [switch]$strong)
    $script:Hits++
    if ($strong) { $script:StrongHits++; P ('  [高置信] ' + $t) 'Red' }
    else { P ('  [需人工确认] ' + $t) 'Yellow' } }

# 后台 job 的行协议："标记|文本"
#   H=高置信命中  h=需人工确认命中  o=[OK]  y=黄字  g=灰字  S/s=服务行(红/黄，直接计数)
function Show-Lines { param($arr)
    foreach ($line in @($arr)) {
        if ($null -eq $line) { continue }
        $t = [string]$line
        if ($t.Length -lt 2) { continue }
        $tag = $t.Substring(0, 1); $txt = $t.Substring(2)
        switch -CaseSensitive ($tag) {
            'H' { Hit $txt -strong }
            'h' { Hit $txt }
            'o' { Ok $txt }
            'y' { P $txt 'Yellow' }
            'S' { P $txt 'Red'; $script:Hits++; $script:StrongHits++ }
            's' { P $txt 'Yellow'; $script:Hits++ }
            default { P $txt 'Gray' }
        }
    }
}
# 取 job 结果；job 还没跑完就在屏幕上提示一行（不写进报告）；job 失败则同步补跑
function Wait-Lines { param($job, $fb, [object[]]$fbArgs)
    $lines = $null
    if ($job) {
        if ($job.State -eq 'Running') { Write-Host '  （后台查询中，请稍候…）' -ForegroundColor DarkGray }
        $lines = @(Receive-Job -Job $job -Wait -AutoRemoveJob)
    }
    if ($null -eq $lines -or $lines.Count -eq 0) { $lines = @(& $fb @fbArgs) }
    Show-Lines $lines
}

# 特征词：generic = 宽泛匹配（可能误报，标人工确认）；strong = 强特征（基本就是代理工具）
$generic = @('clash','mihomo','v2ray','xray','sing-box','singbox','sing_box','shadowsocks',
             'shadowsocksr','trojan','nekoray','qv2ray','netch','proxifier','hysteria','tuic',
             'naive','lantern','psiphon','freegate','ultrasurf','geph','outline','hiddify',
             'wintun','tap-windows','tun2socks','verge','v2fly','clashx')
$strong  = @('clash','mihomo','v2ray','xray','sing-box','singbox','shadowsocks','nekoray',
             'qv2ray','netch','proxifier','hysteria','naiveproxy','tuic','lantern','psiphon',
             'freegate','ultrasurf','geph','outline','hiddify','trojan-go','v2fly',
             'clash-verge','clash for windows','v2rayn','shadowsocksr','clashx')

function Match-Any { param([string]$text, [string[]]$kw)
    if ([string]::IsNullOrEmpty($text)) { return $false }
    foreach ($k in $kw) {
        if ($text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false }
function Is-Strong { param([string]$text) return (Match-Any $text $strong) }

# ================= 后台 job 的 6 个脚本块（各自带一份匹配函数，独立进程执行） =================

$sbDns = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    $out = @()
    try {
        Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
            $dns = @()
            try {
                $dns = @(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 |
                    Select-Object -ExpandProperty ServerAddresses)
            } catch { }
            $t = if ($dns.Count -gt 0) { $dns -join ', ' } else { '(自动获取)' }
            if ($dns.Count -gt 0 -and (($dns -join ',') -match '198\.18\.|127\.0\.0\.1|0\.0\.0\.0')) {
                $out += 'H|网卡「' + $_.Name + '」DNS = ' + $t + '（代理残留，代理一关就没人应答）'
            } else {
                $out += 'g|  ' + $_.Name + '  DNS = ' + $t
            }
        }
    } catch { $out += 'y|  读取网卡 DNS 失败' }
    $out
}

$sbRoute = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    $out = @()
    try {
        $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric)
        if ($routes.Count -eq 0) { $out += 'H|没有默认路由（本身可能就是断网原因）' }
        foreach ($r in $routes) {
            $out += 'g|  默认路由：' + $r.InterfaceAlias + ' -> ' + $r.NextHop + ' (metric ' + $r.RouteMetric + ')'
        }
        $fake = @(Get-NetRoute | Where-Object { $_.DestinationPrefix -match '^198\.18\.' })
        if ($fake.Count -gt 0) {
            foreach ($r in $fake) { $out += 'H|198.18 fake-ip 路由残留：' + $r.DestinationPrefix + ' -> ' + $r.InterfaceAlias }
        } else { $out += 'o|无 198.18 fake-ip 路由' }
    } catch { $out += 'y|  读取路由表失败' }
    $out
}

$sbNic = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    function MAny { param([string]$text, [string[]]$kw)
        if ([string]::IsNullOrEmpty($text)) { return $false }
        foreach ($k in $kw) { if ($text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        return $false }
    function IsS { param([string]$text) return (MAny $text $strong) }
    $out = @(); $found = $false; $seenNics = @{}
    Get-NetAdapter | ForEach-Object {
        $seenNics[$_.Name.ToLower()] = $true
        $seenNics[$_.InterfaceDescription.ToLower()] = $true
        if ((MAny $_.Name $generic) -or (MAny $_.InterfaceDescription $generic)) {
            if ((IsS $_.Name) -or (IsS $_.InterfaceDescription)) {
                $out += 'H|网卡：' + $_.Name + '  [' + $_.Status + ']  ' + $_.InterfaceDescription
            } else {
                $out += 'h|网卡：' + $_.Name + '  [' + $_.Status + ']  ' + $_.InterfaceDescription
            }
            $found = $true
        }
    }
    try {
        Get-PnpDevice -Class Net | Where-Object {
            $_.FriendlyName -and $_.InstanceId -and $_.InstanceId -notmatch '^SWD' -and
            -not $seenNics.ContainsKey($_.FriendlyName.ToLower())
        } | ForEach-Object {
            if (MAny $_.FriendlyName $generic) {
                if (IsS $_.FriendlyName) { $out += 'H|设备（含已禁用/幽灵）：' + $_.FriendlyName + '  [' + $_.Status + ']' }
                else { $out += 'h|设备（含已禁用/幽灵）：' + $_.FriendlyName + '  [' + $_.Status + ']' }
                $found = $true
            }
        }
    } catch { }
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards\*' | ForEach-Object {
        if (MAny $_.Description $generic) {
            if (IsS $_.Description) { $out += 'H|注册表网卡记录：' + $_.ServiceName + ' - ' + $_.Description }
            else { $out += 'h|注册表网卡记录：' + $_.ServiceName + ' - ' + $_.Description }
            $found = $true
        }
    }
    if (-not $found) { $out += 'o|未发现代理类虚拟网卡' }
    $out
}

$sbSvc = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    function MAny { param([string]$text, [string[]]$kw)
        if ([string]::IsNullOrEmpty($text)) { return $false }
        foreach ($k in $kw) { if ($text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        return $false }
    function IsS { param([string]$text) return (MAny $text $strong) }
    $out = @(); $found = $false
    try {
        Get-CimInstance Win32_Service | ForEach-Object {
            if ((MAny $_.Name $generic) -or (MAny $_.DisplayName $generic) -or (MAny $_.PathName $generic)) {
                $line = '  服务：' + $_.Name + '  [' + $_.State + ']  ' + $_.PathName
                if (IsS $_.Name) { $out += 'S|' + $line } else { $out += 's|' + $line }
                $found = $true
            }
        }
    } catch { $out += 'y|  读取服务列表失败（可能需要管理员权限）' }
    if (-not $found) { $out += 'o|未发现代理类服务/驱动' }
    $out
}

$sbTask = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    function MAny { param([string]$text, [string[]]$kw)
        if ([string]::IsNullOrEmpty($text)) { return $false }
        foreach ($k in $kw) { if ($text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        return $false }
    function IsS { param([string]$text) return (MAny $text $strong) }
    $out = @(); $found = $false
    try {
        Get-ScheduledTask | ForEach-Object {
            $t = $_
            $exec = ($t.Actions | ForEach-Object { ([string]$_.Execute) + ' ' + ([string]$_.Arguments) }) -join ' ; '
            if ((MAny $t.TaskName $generic) -or (MAny $exec $generic)) {
                $line = '任务：' + $t.TaskPath + $t.TaskName + '  执行：' + $exec
                if ((IsS $t.TaskName) -or (IsS $exec)) { $out += 'H|' + $line } else { $out += 'h|' + $line }
                $found = $true
            }
        }
    } catch { $out += 'y|  读取计划任务失败（可能需要管理员权限）' }
    if (-not $found) { $out += 'o|未发现代理类计划任务' }
    $out
}

$sbLnk = {
    param($generic, $strong)
    $ErrorActionPreference = 'SilentlyContinue'
    function MAny { param([string]$text, [string[]]$kw)
        if ([string]::IsNullOrEmpty($text)) { return $false }
        foreach ($k in $kw) { if ($text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        return $false }
    function IsS { param([string]$text) return (MAny $text $strong) }
    $script:lnkOut = @(); $script:lnkFound = $false
    function Walk-Lnk([string]$dir) {
        try {
            foreach ($f in [IO.Directory]::EnumerateFiles($dir, '*.lnk', 'TopDirectoryOnly')) {
                $n = [IO.Path]::GetFileName($f)
                if (MAny $n $generic) {
                    if (IsS $n) { $script:lnkOut += 'H|快捷方式：' + $f } else { $script:lnkOut += 'h|快捷方式：' + $f }
                    $script:lnkFound = $true
                }
            }
        } catch { }
        try {
            foreach ($sd in [IO.Directory]::EnumerateDirectories($dir)) { Walk-Lnk $sd }
        } catch { }
    }
    $lnkRoots = @(
        "$env:APPDATA\Microsoft\Windows\Recent",
        "$env:USERPROFILE\Desktop",
        "$env:PUBLIC\Desktop",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs"
    )
    foreach ($d in $lnkRoots) {
        if (Test-Path $d) { Walk-Lnk $d }
    }
    $out = @($script:lnkOut)
    if (-not $script:lnkFound) { $out += 'o|未发现代理类快捷方式/最近使用记录' }
    $out
}

P ''
P '==================================================' 'White'
P '      代理 / 翻墙工具痕迹一键全检（只读取证）' 'White'
P '==================================================' 'White'
P ('  管理员权限：' + $IsAdmin)
P ('  计算机名：' + $env:COMPUTERNAME + '    时间：' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
P '  本脚本只读，不修改这台电脑的任何设置。'
P ''

# 先把 6 个慢查询丢到后台并行跑，主线程同时查快的项目
$jobs = @{}
foreach ($it in @(
    @('dns', $sbDns), @('route', $sbRoute), @('nic', $sbNic),
    @('svc', $sbSvc), @('task', $sbTask), @('lnk', $sbLnk)
)) {
    try { $jobs[$it[0]] = Start-Job -Name $it[0] -ScriptBlock $it[1] -ArgumentList $generic, $strong } catch { $jobs[$it[0]] = $null }
}
$jDns = $jobs['dns']; $jRoute = $jobs['route']; $jNic = $jobs['nic']
$jSvc = $jobs['svc']; $jTask = $jobs['task']; $jLnk = $jobs['lnk']

# ---------------- 1 进程 ----------------
Head '第 1 项  正在运行的代理进程'
$proc = @(Get-Process | Where-Object { Match-Any $_.ProcessName $generic } |
    Select-Object -ExpandProperty ProcessName -Unique)
if ($proc.Count -gt 0) {
    foreach ($n in $proc) { Hit ("进程正在运行：$n") -strong:(Is-Strong $n) }
} else { Ok '没有发现代理类进程' }

# ---------------- 2 WinINET ----------------
Head '第 2 项  系统代理设置 WinINET（浏览器用的那套）'
$r = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($r) {
    $pe = 0; try { $pe = [int]$r.ProxyEnable } catch { }
    $ps = ''; if ($r.PSObject.Properties.Name -contains 'ProxyServer') { $ps = [string]$r.ProxyServer }
    $pac = ''; if ($r.PSObject.Properties.Name -contains 'AutoConfigURL') { $pac = [string]$r.AutoConfigURL }
    $ad = $null; if ($r.PSObject.Properties.Name -contains 'AutoDetect') { $ad = [int]$r.AutoDetect }
    P ('  ProxyEnable   = ' + $pe + '   （1 = 开着系统代理）') $(if ($pe -eq 1) { 'Red' } else { 'Gray' })
    if ($ps)  { Hit ('ProxyServer   = ' + $ps) -strong:$true } else { P '  ProxyServer   = (空)' }
    if ($pac) { Hit ('AutoConfigURL = ' + $pac) -strong:$true } else { P '  AutoConfigURL = (空)' }
    if ($null -ne $ad) { P ('  AutoDetect    = ' + $ad) }
    $ck = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'
    if ($ck) {
        $ck.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
            $v = $ck.PSObject.Properties[$_.Name].Value
            if ($v -is [byte[]] -and $v.Length -gt 8) {
                $f = $v[8]
                if ($f -band 0x0E) {
                    Hit ('局域网设置勾选位：' + $_.Name + ' = 0x' + ('{0:X2}' -f $f) +
                        '（0x02=自动检测 0x04=自动配置脚本 0x08=使用代理服务器）') -strong:$true
                } else {
                    P ('  ' + $_.Name + ' 勾选位 = 0x' + ('{0:X2}' -f $f) + '（无代理勾选）')
                }
            }
        }
    }
} else {
    P '  读不到 Internet Settings 注册表项' 'Yellow'
}

# ---------------- 3 WinHTTP ----------------
Head '第 3 项  WinHTTP 代理（程序用的那套）'
try {
    $show = @(& netsh winhttp show proxy 2>&1)
    $text = (($show | ForEach-Object { [string]$_ }) -join ' ')
    $m = [regex]::Match($text, '\d{1,3}(\.\d{1,3}){3}:\d{1,5}')
    $m2 = [regex]::Match($text, 'https?://[^\s]+')
    if ($m.Success) { Hit ('检测到 WinHTTP 代理：' + $m.Value) -strong:$true }
    elseif ($m2.Success) { Hit ('检测到 WinHTTP 代理：' + $m2.Value) -strong:$true }
    else { Ok 'WinHTTP 代理 = 直接访问（无代理）' }
} catch { P '  读取 WinHTTP 代理失败' 'Yellow' }

# ---------------- 4 环境变量 ----------------
Head '第 4 项  代理环境变量'
$found = $false
foreach ($n in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')) {
    foreach ($s in @('User','Machine')) {
        $v = [Environment]::GetEnvironmentVariable($n, $s)
        if ($v) { Hit ("环境变量 [$s] $n = $v"); $found = $true }
    }
}
$h = Get-ItemProperty 'HKCU:\Environment'
if ($h) {
    $h.PSObject.Properties | Where-Object { $_.Name -match 'proxy' -and $_.Name -notlike 'PS*' } | ForEach-Object {
        Hit ('HKCU\Environment  ' + $_.Name + ' = ' + $_.Value); $found = $true
    }
}
if (-not $found) { Ok '未发现代理环境变量' }

# ---------------- 5 网卡 DNS（后台 job） ----------------
Head '第 5 项  网卡 DNS（代理残留常见 198.18.x.x / 127.0.0.1）'
Wait-Lines $jDns $sbDns $generic, $strong

# ---------------- 6 路由表（后台 job） ----------------
Head '第 6 项  路由表（默认路由 + 198.18 fake-ip 残留）'
Wait-Lines $jRoute $sbRoute $generic, $strong

# ---------------- 7 网络适配器（后台 job） ----------------
Head '第 7 项  网络适配器（TUN/TAP 虚拟网卡，含已禁用/幽灵设备）'
Wait-Lines $jNic $sbNic $generic, $strong

# ---------------- 8 hosts ----------------
Head '第 8 项  hosts 文件可疑记录'
try {
    $hp = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
    $hl = @(Get-Content -LiteralPath $hp | Where-Object { $_.Trim() -ne '' -and -not $_.Trim().StartsWith('#') })
    $susp = @($hl | Where-Object { $_ -match '^\s*(127\.0\.0\.1|0\.0\.0\.0)\s' -and $_ -notmatch '\slocalhost(\s|$)' })
    if ($susp.Count -gt 0) {
        foreach ($l in $susp) { Hit ('hosts 指向本机/黑洞：' + $l.Trim()) }
    } else { Ok ('hosts 无指向本机/黑洞的记录（自定义共 ' + $hl.Count + ' 条）') }
} catch { P '  读取 hosts 失败' 'Yellow' }

# ---------------- 9 已安装程序 ----------------
Head '第 9 项  已安装程序（注册表卸载项）'
$found = $false
$uninstRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($rr in $uninstRoots) {
    Get-ItemProperty $rr | ForEach-Object {
        if (Match-Any $_.DisplayName $generic) {
            Hit $_.DisplayName -strong:(Is-Strong $_.DisplayName)
            if ($_.InstallLocation) { P ('          路径：' + $_.InstallLocation.Trim()) 'Gray' }
            $found = $true
        }
    }
}
if (-not $found) { Ok '未发现代理/翻墙类已安装程序' }

# ---------------- 10 自启动 ----------------
Head '第 10 项  自启动项'
$found = $false
$runRoots = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rr in $runRoots) {
    $item = Get-ItemProperty $rr
    if ($item) {
        $item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
            if ((Match-Any $_.Name $generic) -or (Match-Any ([string]$_.Value) $generic)) {
                Hit ("$rr  ->  " + $_.Name + ' = ' + $_.Value) `
                    -strong:((Is-Strong $_.Name) -or (Is-Strong ([string]$_.Value)))
                $found = $true
            }
        }
    }
}
$startupDirs = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($d in $startupDirs) {
    Get-ChildItem $d -File | ForEach-Object {
        if (Match-Any $_.Name $generic) { Hit ('启动文件夹：' + $_.FullName) -strong:(Is-Strong $_.Name); $found = $true }
    }
}
if (-not $found) { Ok '未发现代理类自启动项' }

# ---------------- 11 服务 / 驱动（后台 job） ----------------
Head '第 11 项  服务与驱动（含已停止的）'
Wait-Lines $jSvc $sbSvc $generic, $strong

# ---------------- 12 计划任务（后台 job） ----------------
Head '第 12 项  计划任务'
Wait-Lines $jTask $sbTask $generic, $strong

# ---------------- 13 Prefetch ----------------
Head '第 13 项  Prefetch 执行历史（需管理员权限）'
try {
    $pf = @(Get-ChildItem 'C:\Windows\Prefetch' -File -Filter '*.pf' |
        Where-Object { Match-Any $_.Name $generic })
    if ($pf.Count -gt 0) {
        $pf | Select-Object -First 30 | ForEach-Object {
            Hit ('Prefetch：' + $_.Name) -strong:(Is-Strong $_.Name)
        }
        if ($pf.Count -gt 30) { P ('  ...共 ' + $pf.Count + ' 条，只显示前 30 条') 'Gray' }
    } else { Ok 'Prefetch 里没有代理工具的执行记录' }
} catch { P '  Prefetch 目录需要管理员权限，已跳过（下次用管理员运行可查）' 'Yellow' }

# ---------------- 14 快捷方式 / 最近记录（后台 job） ----------------
Head '第 14 项  快捷方式与最近使用记录'
Wait-Lines $jLnk $sbLnk $generic, $strong

# ---------------- 15 常见安装/配置目录 ----------------
Head '第 15 项  常见安装/配置目录'
$found = $false
$dirPatterns = @(
    "$env:LOCALAPPDATA\Programs\Clash*", "$env:LOCALAPPDATA\Programs\mihomo*",
    "$env:LOCALAPPDATA\Programs\Netch*", "$env:LOCALAPPDATA\Programs\v2rayN*",
    "$env:LOCALAPPDATA\Programs\Hiddify*", "$env:LOCALAPPDATA\clash-verge*",
    "$env:APPDATA\Clash*", "$env:APPDATA\mihomo*", "$env:APPDATA\Hiddify*",
    "$env:APPDATA\io.github.clash*",
    "$env:USERPROFILE\.config\clash*", "$env:USERPROFILE\.config\mihomo*",
    "$env:USERPROFILE\.config\sing-box*", "$env:USERPROFILE\.nekoray*", "$env:USERPROFILE\.qv2ray*",
    "$env:ProgramData\Clash*", "$env:ProgramData\v2ray*", "$env:ProgramData\Hiddify*",
    'C:\Program Files\Clash*', 'C:\Program Files\v2ray*', 'C:\Program Files\Shadowsocks*',
    'C:\Program Files\sing-box*', 'C:\Program Files\Lantern*', 'C:\Program Files\Psiphon*',
    'C:\Program Files\Geph*', 'C:\Program Files\Outline*', 'C:\Program Files\Hiddify*',
    'C:\Program Files\Nekoray*', 'C:\Program Files\Netch*', 'C:\Program Files\Proxifier*',
    'C:\Program Files (x86)\Clash*', 'C:\Program Files (x86)\v2ray*',
    'C:\Program Files (x86)\Shadowsocks*', 'C:\Program Files (x86)\Lantern*',
    'C:\Program Files (x86)\Psiphon*', 'C:\Program Files (x86)\Proxifier*'
)
foreach ($p in $dirPatterns) {
    if (Test-Path $p) { Hit ('存在目录：' + $p) -strong:$true; $found = $true }
}
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2 OR DriveType=3" | ForEach-Object {
    Get-ChildItem ($_.DeviceID + '\') -Directory | Where-Object { Match-Any $_.Name $generic } | ForEach-Object {
        Hit ('盘根目录（便携版常装这里）：' + $_.FullName) -strong:(Is-Strong $_.Name)
        $found = $true
    }
}
if (-not $found) { Ok '未发现常见安装/配置目录' }

# ---------------- 16 下载目录 ----------------
Head '第 16 项  下载目录里的代理工具安装包'
$found = $false
if (Test-Path "$env:USERPROFILE\Downloads") {
    $dl = @(Get-ChildItem "$env:USERPROFILE\Downloads" -File | Where-Object {
        ($_.Extension -match '\.(exe|zip|7z|rar|msi|dmg|apk)$') -and (Match-Any $_.Name $generic)
    })
    if ($dl.Count -gt 0) {
        $dl | Select-Object -First 20 | ForEach-Object {
            Hit ('下载：' + $_.Name + '  (' + [math]::Round($_.Length / 1MB, 1) + 'MB)') -strong:(Is-Strong $_.Name)
        }
        if ($dl.Count -gt 20) { P ('  ...共 ' + $dl.Count + ' 个，只显示前 20') 'Gray' }
    } else { Ok '下载目录未发现代理工具安装包' }
} else { P '  没有 Downloads 目录，跳过' 'Gray' }

# ---------------- 17 连通性 ----------------
Head '第 17 项  连通性（网页能否打开）'
Write-Host '  （正在试连网页，断网时最多等 12 秒…）' -ForegroundColor DarkGray
$webOK = $false
foreach ($u in @('http://www.baidu.com', 'http://www.msftconnecttest.com/connecttest.txt')) {
    try {
        $resp = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 6
        if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400) { $webOK = $true; break }
    } catch { }
}
if ($webOK) { Ok '网页可以正常打开' }
else { Hit '网页打不开（可能正被残留代理卡死）' -strong:$true }

# ---------------- 汇总 ----------------
P ''
P '================ 汇总 ================' 'White'
if ($script:Hits -gt 0) {
    P ('  共发现 ' + $script:Hits + ' 处痕迹（高置信 ' + $script:StrongHits + ' 处），请逐条人工核对。') 'Yellow'
} else {
    P '  未发现任何代理/翻墙工具痕迹。' 'Green'
}
P '  提醒：没有痕迹不代表一定没用过（干净卸载+清理后检测不到）。'
P '        铁证通常是：虚拟网卡(Wintun/TAP)、Prefetch 记录、服务、自启动。'

# ---------------- 保存报告 ----------------
$dir = Join-Path $PSScriptRoot '检测记录'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$file = Join-Path $dir (($env:COMPUTERNAME) + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
try {
    [IO.File]::WriteAllLines($file, $script:Out.ToArray(), (New-Object System.Text.UTF8Encoding($true)))
    P ''
    P ('  报告已保存到 U 盘：' + $file) 'Green'
} catch {
    P ('  报告保存失败：' + $_.Exception.Message) 'Yellow'
}

P ''
P '  按回车键关闭窗口...'
Read-Host | Out-Null
