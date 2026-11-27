# Движок правок. Имена функций не короче трёх букв: r, h и другие короткие в PowerShell заняты.
# Запускается только из admin.py с правами администратора, значения приходят из tweaks.py.
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
function Msg($ru,$en){ if($EN){ $en }else{ $ru } }
$dir=Join-Path $env:ProgramData 'security-tool'
if(Test-Path -LiteralPath $dir){
  $owner=(Get-Acl -LiteralPath $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if($owner -notin 'S-1-5-32-544','S-1-5-18'){ Rename-Item -LiteralPath $dir ('security-tool.old'+(Get-Random)) } }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /setowner '*S-1-5-32-544' | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Get-ChildItem -LiteralPath $dir -Filter 'run_*.log' | Remove-Item -Force -ErrorAction SilentlyContinue
$log=Join-Path $dir "run_$RUN.log"; $undoPath=Join-Path $dir 'undo.jsonl'
function Say($k,$t){ [IO.File]::AppendAllText($log,"$k`t$(([string]$t) -replace '\s+',' ')`n") }

# ---------- журнал отката ----------
$undo=New-Object System.Collections.ArrayList; $seen=@{}; $group=''; $tag=''; $title=''; $done=0; $total=1
if(Test-Path -LiteralPath $undoPath){ foreach($l in [IO.File]::ReadAllLines($undoPath)){ if($l){ $e=ConvertFrom-Json $l; [void]$undo.Add($e); $seen[$e.key]=1 } } }
function Save($e){ $e.group=$group; $e.tag=$tag; $seen[$e.key]=1; $o=[pscustomobject]$e; [void]$undo.Add($o)
  [IO.File]::AppendAllText($undoPath,(ConvertTo-Json $o -Compress -Depth 5)+"`n") }

# ---------- реестр, службы, задачи ----------
function Root($h){ if($h -eq 'HKLM'){ [Microsoft.Win32.Registry]::LocalMachine }else{ [Microsoft.Win32.Registry]::Users } }
function HasKey($root,$p){ $k=$root.OpenSubKey($p); if($k){ $k.Close(); $true }else{ $false } }
function PutReg($h,$p,$n,$t,$v){
  if($h -eq 'HKCU'){ $h='HKU'; $p="$SID\$p" }
  $root=Root $h; $key="reg|$h|$p|$n"
  if(-not $seen.ContainsKey($key)){
    $had=$false; $old=$null; $kind=''; $made=''
    $k=$root.OpenSubKey($p)
    if($k){ if($k.GetValueNames() -contains $n){ $had=$true; $kind=[string]$k.GetValueKind($n); $old=$k.GetValue($n,$null,'DoNotExpandEnvironmentNames') }; $k.Close() }
    else{ $made=$p; $q=$p
      while($q.Contains('\')){ $q=$q.Substring(0,$q.LastIndexOf('\')); if(HasKey $root $q){ break }; $made=$q } }
    Save @{key=$key;kind='reg';hive=$h;path=$p;name=$n;had=$had;type=$kind;old=$old;made=$made} }
  $k=$root.CreateSubKey($p)
  try{ $k.SetValue($n,$v,[Microsoft.Win32.RegistryValueKind]$t) }finally{ $k.Close() } }
function OffSvc($n){ $s=Get-Service -Name $n -ErrorAction SilentlyContinue; if(-not $s){ return }
  if(-not $seen.ContainsKey("svc|$n")){ Save @{key="svc|$n";kind='svc';name=$n;old=[string]$s.StartType;run=([string]$s.Status -eq 'Running')} }
  Set-Service -Name $n -StartupType Disabled
  Stop-Service -Name $n -Force -NoWait -ErrorAction SilentlyContinue }
function OffTask($path,$name){ foreach($t in @(Get-ScheduledTask -TaskPath $path -TaskName $name -ErrorAction SilentlyContinue)){
  if([string]$t.State -eq 'Disabled'){ continue }
  $key="task|$($t.TaskPath)|$($t.TaskName)"
  if(-not $seen.ContainsKey($key)){ Save @{key=$key;kind='task';path=$t.TaskPath;name=$t.TaskName} }
  Disable-ScheduledTask -TaskPath $t.TaskPath -TaskName $t.TaskName | Out-Null } }

# ---------- hosts ----------
$latin=[Text.Encoding]::GetEncoding(28591)   # байты чужих строк сохраняются как есть
$hosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
function WriteHosts($text){
  $f=Get-Item -LiteralPath $hosts -Force -ErrorAction SilentlyContinue; $ro=($f -and $f.IsReadOnly)
  if($ro){ $f.IsReadOnly=$false }
  try{ [IO.File]::WriteAllText($hosts,$text,$latin) }finally{ if($ro){ $f.IsReadOnly=$true } } }
function CleanHosts { $t=''; if(Test-Path -LiteralPath $hosts){ $t=[IO.File]::ReadAllText($hosts,$latin) }
  [regex]::Replace($t,'(?s)(\r?\n)?# security-tool begin\r?\n.*?# security-tool end\r?\n','') }
function PutHosts { $t=CleanHosts
  if(-not $seen.ContainsKey('hosts')){ Save @{key='hosts';kind='hosts'} }
  $block="`r`n# security-tool begin`r`n"+(($TRACKERS | ForEach-Object { "0.0.0.0 $_" }) -join "`r`n")+"`r`n# security-tool end`r`n"
  WriteHosts ($t+$block); Clear-DnsClientCache }

# ---------- сеть ----------
function PhysUp { @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface }) }
function SetNetbios {
  $base='SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
  $k=(Root 'HKLM').OpenSubKey($base); if(-not $k){ return }
  foreach($n in $k.GetSubKeyNames()){ PutReg 'HKLM' "$base\$n" 'NetbiosOptions' 'DWord' 2 }; $k.Close() }
function SetWifiRandom { foreach($a in (PhysUp | Where-Object { $_.PhysicalMediaType -match '802\.11' })){
  $k=(Root 'HKLM').OpenSubKey("SOFTWARE\Microsoft\WlanSvc\Interfaces\$($a.InterfaceGuid)"); $was=$null
  if($k){ $was=$k.GetValue('RandomMacState'); $k.Close() }
  if($was -and $was[0] -eq 1){ continue }
  if(-not $seen.ContainsKey("wifi|$($a.Name)")){ Save @{key="wifi|$($a.Name)";kind='wifi';name=$a.Name} }
  $out=netsh wlan set randomization enabled=yes interface="$($a.Name)"
  if($LASTEXITCODE -ne 0){ throw (Msg 'Wi-Fi адаптер не поддерживает случайный MAC' 'the Wi-Fi adapter does not support a random MAC') } } }
function Reach($ip,$name){ $c=New-Object Net.Sockets.TcpClient
  try{ if(-not $c.ConnectAsync($ip,443).Wait(4000)){ return $false }
    $s=New-Object Net.Security.SslStream($c.GetStream(),$false)
    return $s.AuthenticateAsClientAsync($name).Wait(5000) }catch{ return $false }finally{ $c.Close() } }
function DnsWorks { for($i=0;$i -lt 4;$i++){
    foreach($n in 'example.com','ya.ru'){ try{ if(Resolve-DnsName -Name $n -Type A -DnsOnly -QuickTimeout -ErrorAction Stop){ return $true } }catch{} }
    Start-Sleep -Milliseconds 700 }; return $false }
function StaticDns($guid,$tcpip){ $k=(Root 'HKLM').OpenSubKey("SYSTEM\CurrentControlSet\Services\$tcpip\Parameters\Interfaces\$guid"); $v=''
  if($k){ $v=[string]$k.GetValue('NameServer',''); $k.Close() }
  @($v -split '[,\s]+' | Where-Object { $_ }) }
function SetDns {
  $all=@(@{v4='9.9.9.9';v6='2620:fe::fe';host='dns.quad9.net';url='https://dns.quad9.net/dns-query'},
         @{v4='1.1.1.1';v6='2606:4700:4700::1111';host='cloudflare-dns.com';url='https://cloudflare-dns.com/dns-query'},
         @{v4='94.140.14.14';v6='2a10:50c0::ad1:ff';host='dns.adguard-dns.com';url='https://dns.adguard-dns.com/dns-query'})
  $live=@($all | Where-Object { Reach $_.v4 $_.host })
  if($live.Count -eq 0){ throw (Msg 'серверы шифрованного DNS не отвечают, DNS не тронут' 'encrypted DNS servers do not answer, DNS left as is') }
  if(-not (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue)){ BrowserDoh $live
    throw (Msg 'в этой Windows нет шифрованного DNS (он есть в Windows 11), зашифрован только DNS браузеров' 'this Windows has no encrypted DNS (Windows 11 does), only browser DNS is encrypted') }
  if(-not (DnsWorks)){ throw (Msg 'DNS не работал ещё до правки, не тронут' 'DNS was broken before the change, left as is') }
  $script:tag='dns'
  try{
    foreach($a in (PhysUp)){
      $guid=[string]$a.InterfaceGuid; $six=[bool](Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue)
      $ips=@(); foreach($s in $live){ $ips+=$s.v4 }; if($six){ foreach($s in $live){ $ips+=$s.v6 } }
      foreach($s in $live){ foreach($ip in @($s.v4,$s.v6)){ if($ip -notin $ips){ continue }
        $cur=Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
        if(-not $seen.ContainsKey("doh|$ip")){ Save @{key="doh|$ip";kind='doh';addr=$ip;had=[bool]$cur;url=[string]$cur.DohTemplate;fallback=[bool]$cur.AllowFallbackToUdp;auto=[bool]$cur.AutoUpgrade} }
        if($cur){ Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $s.url -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null }
        else{ Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $s.url -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null }
        $f='Doh'; if($ip.Contains(':')){ $f='Doh6' }
        PutReg 'HKLM' "SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$guid\DohInterfaceSettings\$f\$ip" 'DohFlags' 'QWord' ([long]1) } }
      if(-not $seen.ContainsKey("dns|$guid")){ Save @{key="dns|$guid";kind='dns';guid=$guid;servers=@(@(StaticDns $guid 'Tcpip')+@(StaticDns $guid 'Tcpip6'))} }
      Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $ips }
    Clear-DnsClientCache
    if(-not (DnsWorks)){ throw (Msg 'шифрованный DNS не отвечает' 'encrypted DNS does not answer') }
  }catch{ $why=[string]$_; $bad=UndoWhere { $_.tag -eq 'dns' } $false; throw ($why+(Msg ', DNS возвращён как было' ', DNS restored')) }
  finally{ $script:tag='' }
  BrowserDoh $live }
function BrowserDoh($live){ $urls=($live | ForEach-Object { $_.url }) -join ' '
  foreach($b in $CHROMIUM){ PutReg 'HKLM' $b 'DnsOverHttpsMode' 'String' 'secure'; PutReg 'HKLM' $b 'DnsOverHttpsTemplates' 'String' $urls }
  PutReg 'HKLM' "$FIREFOX\DNSOverHTTPS" 'Enabled' 'DWord' 1
  PutReg 'HKLM' "$FIREFOX\DNSOverHTTPS" 'ProviderURL' 'String' $live[0].url }

function DelReg($h,$p,$n){   # удаление со старым значением в журнале: откат вернёт его
  $k=(Root $h).OpenSubKey($p); if(-not $k){ return }
  $has=$k.GetValueNames() -contains $n; $kind=''; $old=$null
  if($has){ $kind=[string]$k.GetValueKind($n); $old=$k.GetValue($n,$null,'DoNotExpandEnvironmentNames') }; $k.Close()
  if(-not $has){ return }
  $key="reg|$h|$p|$n"
  if(-not $seen.ContainsKey($key)){ Save @{key=$key;kind='reg';hive=$h;path=$p;name=$n;had=$true;type=$kind;old=$old;made=''} }
  $k=(Root $h).OpenSubKey($p,$true); try{ $k.DeleteValue($n,$false) }finally{ $k.Close() } }
function BlockGdid { $name='security-tool-wlidsvc'
  if(-not $seen.ContainsKey("fw|$name")){ Save @{key="fw|$name";kind='fw';name=$name} }
  if(-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)){
    New-NetFirewallRule -Name $name -DisplayName 'security tool: Microsoft device ID' -Direction Outbound -Action Block -Profile Any -Program "$env:SystemRoot\System32\svchost.exe" -Service wlidsvc | Out-Null } }
function WipeGdid { foreach($u in @($SID,'S-1-5-18')){ $base="$u\Software\Microsoft\IdentityCRL"
  DelReg 'HKU' "$base\ExtendedProperties" 'LID'
  $prop="$base\Immersive\production\Property"; $k=(Root 'HKU').OpenSubKey($prop)
  if($k){ $names=@($k.GetValueNames() | Where-Object { $_ -match '^[0-9A-Fa-f]{16}$' }); $k.Close(); foreach($n in $names){ DelReg 'HKU' $prop $n } }
  $tok="$base\Immersive\production\Token"; $k=(Root 'HKU').OpenSubKey($tok)
  if($k){ $subs=@($k.GetSubKeyNames()); $k.Close(); foreach($s in $subs){ DelReg 'HKU' "$tok\$s" 'DeviceId'; DelReg 'HKU' "$tok\$s" 'DeviceTicket' } } } }
function SetPublic { foreach($p in @(Get-NetConnectionProfile | Where-Object { [string]$_.NetworkCategory -eq 'Private' })){
  $key="profile|$($p.InterfaceAlias)"
  if(-not $seen.ContainsKey($key)){ Save @{key=$key;kind='profile';name=$p.InterfaceAlias} }
  Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Public } }
function SetHostName {   # новое имя один раз: повторное применение его не меняет
  $base='SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
  if($seen.ContainsKey("reg|HKLM|$base|ComputerName")){ return }
  $join=(Root 'HKLM').OpenSubKey('SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'); $cloud=$false
  if($join){ $cloud=($join.SubKeyCount -gt 0); $join.Close() }
  if($cloud -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain){ throw (Msg 'компьютер в домене организации, имя не тронуто' 'the computer is in an organization domain, name left as is') }
  $abc='ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'; $new='DESKTOP-'+(-join (1..7 | ForEach-Object { $abc[(Get-Random -Maximum 36)] }))
  PutReg 'HKLM' $base 'ComputerName' 'String' $new
  PutReg 'HKLM' 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'NV Hostname' 'String' $new }
function SetMac { $base='SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'; $n=0
  foreach($a in (PhysUp | Where-Object { $_.PhysicalMediaType -notmatch '802\.11' })){
    $k=(Root 'HKLM').OpenSubKey($base)
    foreach($s in @($k.GetSubKeyNames() | Where-Object { $_ -match '^\d{4}$' })){
      $x=$k.OpenSubKey($s); if(-not $x){ continue }; $id=[string]$x.GetValue('NetCfgInstanceId',''); $x.Close()
      if($id -ne [string]$a.InterfaceGuid){ continue }
      $n++
      if($seen.ContainsKey("reg|HKLM|$base\$s|NetworkAddress")){ continue }
      $mac='02'+(-join (1..5 | ForEach-Object { '{0:X2}' -f (Get-Random -Maximum 256) }))   # 02: адрес, назначенный вручную
      PutReg 'HKLM' "$base\$s" 'NetworkAddress' 'String' $mac }
    $k.Close() }
  if($n -eq 0){ throw (Msg 'проводная карта не найдена, для Wi-Fi есть твик «Интернет»' 'no wired card found, for Wi-Fi use the Internet tweak') } }

# ---------- откат ----------
function UndoOne($u){ switch($u.kind){
  'reg' { $root=Root $u.hive
    if($u.had){ $v=$u.old
      switch($u.type){ 'Binary'{ $v=[byte[]]@($u.old) } 'MultiString'{ $v=[string[]]@($u.old) } 'DWord'{ $v=[int]$u.old } 'QWord'{ $v=[long]$u.old } }
      if($null -eq $v){ $v='' }
      $k=$root.CreateSubKey($u.path); try{ $k.SetValue($u.name,$v,[Microsoft.Win32.RegistryValueKind]$u.type) }finally{ $k.Close() } }
    else{ $k=$root.OpenSubKey($u.path,$true); if($k){ $k.DeleteValue($u.name,$false); $k.Close() }
      if($u.made){ $p=$u.path
        while($p.Length -ge $u.made.Length){ $k=$root.OpenSubKey($p); if($k){ $empty=($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0); $k.Close(); if(-not $empty){ break }; $root.DeleteSubKey($p,$false) }
          if(-not $p.Contains('\')){ break }; $p=$p.Substring(0,$p.LastIndexOf('\')) } } } }
  'svc' { if(Get-Service -Name $u.name -ErrorAction SilentlyContinue){ Set-Service -Name $u.name -StartupType $u.old
      if($u.run){ Start-Service -Name $u.name -ErrorAction SilentlyContinue } } }
  'task' { if(Get-ScheduledTask -TaskPath $u.path -TaskName $u.name -ErrorAction SilentlyContinue){ Enable-ScheduledTask -TaskPath $u.path -TaskName $u.name | Out-Null } }
  'hosts' { WriteHosts (CleanHosts); Clear-DnsClientCache }
  'fw' { Get-NetFirewallRule -Name $u.name -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
  'profile' { $p=Get-NetConnectionProfile -InterfaceAlias $u.name -ErrorAction SilentlyContinue
      if(-not $p){ throw (Msg 'сеть сейчас не подключена, подключи её и повтори' 'the network is not connected, connect it and try again') }
      if([string]$p.NetworkCategory -eq 'Public'){ Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private } }
  'wifi' { $o=netsh wlan set randomization enabled=no interface="$($u.name)" }
  'doh' { if($u.had){ Set-DnsClientDohServerAddress -ServerAddress $u.addr -DohTemplate $u.url -AllowFallbackToUdp ([bool]$u.fallback) -AutoUpgrade ([bool]$u.auto) | Out-Null }
      elseif(Get-DnsClientDohServerAddress -ServerAddress $u.addr -ErrorAction SilentlyContinue){ Remove-DnsClientDohServerAddress -ServerAddress $u.addr -Confirm:$false } }
  'dns' { $a=Get-NetAdapter -IncludeHidden | Where-Object { [string]$_.InterfaceGuid -eq $u.guid }
      if($a){ Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        if(@($u.servers).Count){ Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($u.servers) } }
      Clear-DnsClientCache }
} }
function UndoWhere([scriptblock]$f,$show){
  $items=@($undo | Where-Object $f); [array]::Reverse($items); $n=0; $bad=0
  foreach($u in $items){ $n++
    try{ UndoOne $u | Out-Null; $undo.Remove($u); $seen.Remove($u.key) }catch{ $bad++; Say 'E' "$($u.key): $($_.Exception.Message)" }
    if($show){ Say 'P' "$(Msg 'Возврат' 'Restoring')|$n|$($items.Count)" } }
  if($undo.Count){ [IO.File]::WriteAllLines($undoPath,[string[]]@($undo | ForEach-Object { ConvertTo-Json $_ -Compress -Depth 5 })) }
  else{ Remove-Item -LiteralPath $undoPath -Force -ErrorAction SilentlyContinue }
  $bad }
function Op($label,[scriptblock]$b){ $script:done++
  try{ & $b | Out-Null }catch{ Say 'E' "${label}: $($_.Exception.Message)" }
  Say 'P' "$title|$done|$total" }

# ---------- очистка системных папок ----------
$freed=[long]0
function Sweep($d,$days,$filter='*'){   # по ссылкам и точкам соединения не ходит
  if(-not (Test-Path -LiteralPath $d)){ return }
  $cut=(Get-Date).AddDays(-$days); $di=New-Object IO.DirectoryInfo $d
  if($di.Attributes -band [IO.FileAttributes]::ReparsePoint){ return }
  try{ $items=$di.GetFileSystemInfos() }catch{ return }
  foreach($i in $items){
    if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){ continue }
    if($i -is [IO.DirectoryInfo]){ Sweep $i.FullName $days $filter; try{ if($i.LastWriteTime -lt $cut){ $i.Delete() } }catch{} }
    elseif($i.Name -like $filter -and $i.LastWriteTime -lt $cut){ $len=$i.Length; try{ $i.Delete(); $script:freed+=$len }catch{} } } }
function DropDump { $m="$env:SystemRoot\MEMORY.DMP"; if(Test-Path -LiteralPath $m){ $l=(Get-Item -LiteralPath $m -Force).Length; Remove-Item -LiteralPath $m -Force; $script:freed+=$l } }
function SweepUpdates {
  $on=@('wuauserv','bits' | Where-Object { (Get-Service $_).Status -eq 'Running' })
  try{ foreach($s in $on){ Stop-Service $s -Force }; Sweep "$env:SystemRoot\SoftwareDistribution\Download" 0 }
  finally{ foreach($s in $on){ Start-Service $s -ErrorAction SilentlyContinue } } }
