<#
Asset Manager - collector for Windows (Windows PowerShell 5.1 or later).

It READS what is on this computer and sends it to the platform, or writes it to a file. It changes nothing.
It never reads passwords, file contents, e-mail or browser data, and never sends the command lines of programs,
because those may contain passwords.

  Send:   .\collect.ps1 -Url https://assets.example.com -KeyFile C:\ProgramData\AssetManager\key.txt
  File:   .\collect.ps1 -OutFile scan.json
  Plan:   .\collect.ps1 -Url ... -KeyFile ... -Install      (every day, as SYSTEM; needs an administrator)

Run it as an administrator for the full picture. Without those rights it still works, and says what it left out.
#>
param([string]$Url, [string]$KeyFile, [string]$OutFile, [string]$Company, [string]$Site, [switch]$Install)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Off
$Version = '1.0'
$leftOut = New-Object System.Collections.Generic.List[string]
function Get-Part($name, [scriptblock]$work) {
    try { & $work } catch { $leftOut.Add("$name`: $($_.Exception.Message)".Substring(0, [Math]::Min(200, "$name`: $($_.Exception.Message)".Length))) }
}
function Format-Day($d) { if ($d) { ([datetime]$d).ToString('yyyy-MM-dd') } }

if ($Install) {
    if (-not $Url -or -not $KeyFile) { throw 'Use -Install together with -Url and -KeyFile.' }
    $line = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PSCommandPath`" -Url `"$Url`" -KeyFile `"$KeyFile`""
    if ($Company) { $line += " -Company `"$Company`"" }
    if ($Site) { $line += " -Site `"$Site`"" }
    $when = New-ScheduledTaskTrigger -Daily -At '02:00' -RandomDelay (New-TimeSpan -Hours 3)     # spread, so that not every server reports at once
    Register-ScheduledTask -TaskName 'Asset Manager collector' -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $line) -Trigger $when `
        -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 20)) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Write-Host 'Planned: every day between 02:00 and 05:00.'; return
}
if (-not $Url -and -not $OutFile) { throw 'Give -Url and -KeyFile to send the scan, or -OutFile to write it to a file.' }

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$full = (New-Object Security.Principal.WindowsPrincipal $me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
$product = Get-CimInstance Win32_ComputerSystemProduct; $bios = Get-CimInstance Win32_BIOS
$enclosure = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$cpu = @(Get-CimInstance Win32_Processor)
$fqdn = if ($cs.PartOfDomain) { "$($cs.DNSHostName).$($cs.Domain)" } else { $cs.DNSHostName }
$virtual = "$($cs.Manufacturer) $($cs.Model)" -match 'VMware|Virtual|KVM|QEMU|Xen|Amazon EC2|Google|OpenStack'

# Updates: the newest of the hotfix list and the update history
$updates = @(Get-Part 'updates' { Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 200 | ForEach-Object { @{ name = $_.HotFixID; installed_on = Format-Day $_.InstalledOn } } })
$history = Get-Part 'update history' {
    $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $n = [Math]::Min(80, $s.GetTotalHistoryCount())
    if ($n) { $s.QueryHistory(0, $n) | Where-Object { $_.ResultCode -eq 2 -and $_.Title -notmatch 'Defender|Security Intelligence' } | Sort-Object Date -Descending | Select-Object -First 1 -ExpandProperty Date }
}
$lastUpdate = @($(if ($updates) { $updates[0].installed_on }), (Format-Day $history)) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1

# Who runs what: names only, never command lines
$procs = @{}; Get-CimInstance Win32_Process -Property Name, ProcessId, ExecutablePath, WorkingSetSize | ForEach-Object { $procs[[int]$_.ProcessId] = $_ }
$who = @{}
if ($full) { Get-Part 'process accounts' { Get-Process -IncludeUserName | ForEach-Object { $who[[int]$_.Id] = $_.UserName } } }
$processes = @($procs.Values | Group-Object { "$($_.Name)|$($who[[int]$_.ProcessId])" } | ForEach-Object {
    $f = $_.Group[0]; @{ name = $f.Name; count = $_.Count; account = $who[[int]$f.ProcessId]; path = ($_.Group.ExecutablePath | Where-Object { $_ } | Select-Object -First 1); memory_mb = [Math]::Round(($_.Group | Measure-Object WorkingSetSize -Sum).Sum / 1MB, 1) } })
$services = @(Get-Part 'services' { Get-CimInstance Win32_Service | ForEach-Object { @{ name = $_.Name; label = $_.DisplayName; state = $_.State.ToLower(); start = $_.StartMode.ToLower(); account = $_.StartName } } })

$tcp = @(Get-Part 'connections' { Get-NetTCPConnection -State Listen, Established })
$listen = @($tcp | Where-Object { $_.State -eq 'Listen' })
$own = @{}; $listen | ForEach-Object { $own[[int]$_.LocalPort] = 1 }
$ports = @($listen | Group-Object LocalPort, LocalAddress | ForEach-Object { $x = $_.Group[0]; @{ protocol = 'tcp'; address = $x.LocalAddress; port = [int]$x.LocalPort; process = $procs[[int]$x.OwningProcess].Name } })
$ports += @(Get-Part 'udp ports' { Get-NetUDPEndpoint | Where-Object LocalPort -lt 49152 | Group-Object LocalPort, LocalAddress | ForEach-Object { $x = $_.Group[0]; @{ protocol = 'udp'; address = $x.LocalAddress; port = [int]$x.LocalPort; process = $procs[[int]$x.OwningProcess].Name } } })
# Outgoing connections only: those to other servers, and those to the internet. Only the addresses are read, never what is sent
$connections = @($tcp | Where-Object { $_.State -eq 'Established' -and -not $own[[int]$_.LocalPort] -and $_.RemoteAddress -notmatch '^(127\.|::1$|::$|0\.0\.0\.0$)' } | Group-Object RemoteAddress, RemotePort, OwningProcess | Sort-Object Count -Descending | Select-Object -First 1000 |
    ForEach-Object { $x = $_.Group[0]; @{ address = $x.RemoteAddress; port = [int]$x.RemotePort; process = $procs[[int]$x.OwningProcess].Name; count = $_.Count } })

# Accounts that can use this computer
$admins = @{}
Get-Part 'administrators' { Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $admins[$_.SID.Value] = $_ } }
$accounts = @(Get-Part 'accounts' { Get-LocalUser | ForEach-Object {
    @{ name = $_.Name; full_name = $_.FullName; kind = 'local'; enabled = [bool]$_.Enabled; admin = [bool]$admins[$_.SID.Value]; builtin = $_.SID.Value -match '-50[0-4]$'; last_logon = Format-Day $_.LastLogon
       password_set_on = Format-Day $_.PasswordLastSet; password_never_expires = -not $_.PasswordExpires } } })
$mail = { param($sid) if ($cs.PartOfDomain) { try { $r = ([adsisearcher]"(objectSid=$sid)").FindOne(); if ($r) { @{ mail = "$($r.Properties['mail'])"; name = "$($r.Properties['displayname'])"; off = [bool]([int]"$($r.Properties['useraccountcontrol'])" -band 2) } } } catch {} } }
$local = @{}; $accounts | ForEach-Object { $local["$($_.name)"] = 1 }
$seen = @{}
Get-Part 'profiles' { Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special -and $_.SID -match '^S-1-(5-21|12-1)-' } | ForEach-Object {
    $n = try { (New-Object Security.Principal.SecurityIdentifier $_.SID).Translate([Security.Principal.NTAccount]).Value } catch { $null }
    if ($n -and -not ($n -like "$env:COMPUTERNAME\*")) { $seen[$_.SID] = @{ name = $n; last = $_.LastUseTime } } } }
foreach ($m in $admins.Values) { if ($m.ObjectClass -eq 'User' -and $m.PrincipalSource -ne 'Local' -and -not $seen[$m.SID.Value] -and $m.Name -notlike "$env:COMPUTERNAME\*") { $seen[$m.SID.Value] = @{ name = $m.Name; last = $null } } }
foreach ($sid in $seen.Keys) { $d = & $mail $sid; $accounts += @{ name = $seen[$sid].name; full_name = $d.name; email = $d.mail; kind = 'domain'; enabled = -not $d.off; admin = [bool]$admins[$sid]; builtin = $false; last_logon = Format-Day $seen[$sid].last } }
$services | Where-Object { $_.account -and $_.account -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)' } | ForEach-Object { $_.account } | Sort-Object -Unique | ForEach-Object {
    $short = $_ -replace '^\.\\', ''; if (-not $local[$short] -and -not ($accounts | Where-Object { $_.name -eq $short })) { $accounts += @{ name = $short; kind = 'service'; enabled = $true; admin = $false; builtin = $false } } }
$sessions = @(Get-Part 'sessions' { Get-CimInstance Win32_LogonSession | Where-Object { $_.LogonType -in 2, 10, 11 } | ForEach-Object { $s = $_
    Get-CimAssociatedInstance $s -ResultClassName Win32_Account -ErrorAction SilentlyContinue | ForEach-Object { @{ account = "$($_.Domain)\$($_.Name)"; since = $s.StartTime.ToString('yyyy-MM-dd HH:mm'); kind = $(if ($s.LogonType -eq 10) { 'remote' } else { 'at the machine' }) } } } |
    Where-Object { $_.account -notmatch '\\(DWM|UMFD)-' } | Sort-Object { $_.account } -Unique })

$software = @(Get-Part 'software' { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } | Sort-Object DisplayName, DisplayVersion -Unique |
    ForEach-Object { @{ name = $_.DisplayName; version = $_.DisplayVersion; publisher = $_.Publisher; installed_on = $(if ($_.InstallDate -match '^(\d{4})(\d\d)(\d\d)$') { "$($Matches[1])-$($Matches[2])-$($Matches[3])" }) } } })
$certificates = @(Get-Part 'certificates' { Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { @{ subject = $(if ($_.FriendlyName) { $_.FriendlyName } else { $_.Subject -replace '^CN=([^,]+).*', '$1' }); issuer = ($_.Issuer -replace '^CN=([^,]+).*', '$1'); expires_on = Format-Day $_.NotAfter; place = 'Computer store' } } })
$interfaces = @(Get-Part 'network' { Get-NetIPConfiguration -All | Where-Object NetAdapter | ForEach-Object {
    $a = $_.NetAdapter; @{ name = $_.InterfaceAlias; mac = $a.MacAddress; state = "$($a.Status)".ToLower() -replace '^disconnected$', 'down'; speed = $a.LinkSpeed; gateway = @($_.IPv4DefaultGateway.NextHop)[0]; dns = @($_.DNSServer.ServerAddresses | Select-Object -Unique)
       addresses = @(@($_.IPv4Address) + @($_.IPv6Address) | Where-Object { $_ } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }); dhcp = "$($_.NetIPv4Interface.Dhcp)" -eq 'Enabled' } } })
$disks = @(Get-Part 'disks' { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object Size | ForEach-Object { @{ name = $_.DeviceID; kind = $_.FileSystem; size_gb = [Math]::Round($_.Size / 1GB, 1); free_gb = [Math]::Round($_.FreeSpace / 1GB, 1) } } })
$shares = @(Get-Part 'shares' { Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object { @{ name = $_.Name; path = $_.Path } } })
$tasks = @(Get-Part 'tasks' { Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    @{ name = $_.TaskName; state = "$($_.State)".ToLower(); account = $_.Principal.UserId; last_run = $(if ($i.LastRunTime.Year -gt 2000) { Format-Day $i.LastRunTime }); next_run = Format-Day $i.NextRunTime } } })
$firewall = Get-Part 'firewall' { if (@(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { 'partly or fully off' } else { 'on' } }
$antivirus = Get-Part 'antivirus' { (Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName -Unique) -join ', ' }
$encryption = if ($full) { Get-Part 'disk encryption' { "$((Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus)".ToLower() } }
$secure = if ($full) { Get-Part 'secure boot' { if (Confirm-SecureBootUEFI) { 'on' } else { 'off' } } }
if (-not $full) { $leftOut.Add('Not run as administrator: accounts behind processes, disk encryption and secure boot are not included') }

$scan = [ordered]@{
    format = 1; company = $Company
    collector = @{ version = $Version; platform = 'windows'; full_rights = $full; left_out = @($leftOut); account = $me.Name }
    identity = @{ hostname = $cs.DNSHostName; fqdn = $fqdn; domain = $(if ($cs.PartOfDomain) { $cs.Domain } else { $cs.Workgroup }); uuid = $product.UUID; serial = $bios.SerialNumber; manufacturer = $cs.Manufacturer; model = $cs.Model; kind = $(if ($virtual) { 'virtual' } else { 'physical' }); asset_tag = $enclosure.SMBIOSAssetTag; timezone = (Get-TimeZone).Id; site = $Site }
    os = @{ name = $os.Caption; version = $os.Version; build = "$($os.BuildNumber)"; arch = $os.OSArchitecture; installed_on = Format-Day $os.InstallDate; last_boot = Format-Day $os.LastBootUpTime; last_update = $lastUpdate
        restart_waiting = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') }
    hardware = @{ cpu = $cpu[0].Name; sockets = $cpu.Count; cores = ($cpu | Measure-Object NumberOfCores -Sum).Sum; threads = ($cpu | Measure-Object NumberOfLogicalProcessors -Sum).Sum; memory_gb = [Math]::Round($cs.TotalPhysicalMemory / 1GB, 1); firmware = $bios.SMBIOSBIOSVersion }
    protection = @{ firewall = $firewall; antivirus = $antivirus; disk_encryption = $encryption; secure_boot = $secure }
    disks = $disks; interfaces = $interfaces; processes = $processes; services = $services; ports = $ports; connections = $connections; accounts = $accounts; sessions = $sessions
    software = $software; updates = $updates; certificates = $certificates; shares = $shares; tasks = $tasks
}
$json = $scan | ConvertTo-Json -Depth 6 -Compress
if ($OutFile) { [IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile), $json, (New-Object Text.UTF8Encoding $false)); Write-Host "Written to $OutFile." }
if ($Url) {
    if ($Url -notmatch '^https://' -and $Url -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)') { throw 'The address must start with https://, so that the scan and the key stay private.' }
    $key = if ($KeyFile) { (Get-Content -LiteralPath $KeyFile -TotalCount 1).Trim() } else { $env:ASSET_MANAGER_KEY }
    if (-not $key) { throw 'Give the key with -KeyFile, or in the environment variable ASSET_MANAGER_KEY.' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    for ($try = 1; ; $try++) {
        try {
            $r = Invoke-RestMethod -Method Post -Uri ($Url.TrimEnd('/') + '/api/collect') -Headers @{ Authorization = "Bearer $key" } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 60 -MaximumRedirection 0
            Write-Host "Sent: $($r.server), $($r.changes) changes since the last scan."; break
        } catch {
            $code = [int]$_.Exception.Response.StatusCode
            if ($try -ge 3 -or ($code -ge 400 -and $code -lt 500 -and $code -notin 409, 429)) { Write-Error "The scan could not be sent (HTTP $code): $($_.Exception.Message)" -ErrorAction Continue; exit 1 }
            Start-Sleep -Seconds (5 * $try)
        }
    }
}
if ($leftOut.Count) { Write-Host "Left out: $($leftOut -join '; ')" }
