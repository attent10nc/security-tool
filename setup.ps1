# Первый запуск на новом компьютере: скачивает Python и пакеты в %LOCALAPPDATA%\security-tool\runtime-1.
# Ничего не ставит в систему и не просит прав администратора. Каждый файл сверяется с SHA-256 из этого списка.
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ru = (Get-UICulture).Name -match '^(ru|uk|be|kk)'
function Text2($a, $b) { if ($ru) { $a } else { $b } }

$base = Join-Path $env:LOCALAPPDATA 'security-tool'
$target = Join-Path $base 'runtime-1'
if (Test-Path -LiteralPath (Join-Path $target 'ready')) { exit 0 }

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
$nuget = 'https://www.nuget.org/api/v2/package'; $pypi = 'https://files.pythonhosted.org/packages'
$tz = @('tzdata', "$pypi/c7/b0/003792df09decd6849a5e39c28b513c06e84436a54440380862b5aeff25d/tzdata-2025.3-py2.py3-none-any.whl", '06a47e5700f3081aab02b2e513160914ff0694bce9947d6b76ebd6bf57cfc5d1')
switch ($arch) {
  'AMD64' { $files = @(
    @('Python', "$nuget/python/3.12.10", '0eb85c2dfccccf1b17352de4c397f69194035b7d37149eacc16f1147d93de3b8'),
    @('numpy', "$pypi/51/cf/52a703dbeb0c65807540d29699fef5fda073434ff61846a564d5c296420f/numpy-2.4.1-cp312-cp312-win_amd64.whl", 'e1a27bb1b2dee45a2a53f5ca6ff2d1a7f135287883a1689e930d44d1ff296c87'),
    @('Pillow', "$pypi/a7/87/90b358775a3f02765d87655237229ba64a997b87efa8ccaca7dd3e36e7a7/pillow-12.1.0-cp312-cp312-win_amd64.whl", 'd70534cea9e7966169ad29a903b99fc507e932069a881d0965a1a84bb57f6c6d'), $tz) }
  'ARM64' { $files = @(
    @('Python', "$nuget/pythonarm64/3.12.10", 'e397423b13b1f1db294cd822b13a695b9f95193f2dc4572ff30dd5cd83b99c37'),
    @('numpy', "$pypi/69/80/a828b2d0ade5e74a9fe0f4e0a17c30fdc26232ad2bc8c9f8b3197cf7cf18/numpy-2.4.1-cp312-cp312-win_arm64.whl", '0e6e8f9d9ecf95399982019c01223dc130542960a12edfa8edd1122dfa66a8a8'),
    @('Pillow', "$pypi/5d/cf/881b457eccacac9e5b2ddd97d5071fb6d668307c57cbf4e3b5278e06e536/pillow-12.1.0-cp312-cp312-win_arm64.whl", '65b80c1ee7e14a87d6a068dd3b0aea268ffcabfe0498d38661b00c5b4b22e74c'), $tz) }
  default { $files = @(
    @('Python', "$nuget/pythonx86/3.12.10", '49abd1c405addfd41cf955c2a2a7abcc3c3ee06e8b8013c70a71f61680aed208'),
    @('numpy', "$pypi/31/4c/14cb9d86240bd8c386c881bafbe43f001284b7cce3bc01623ac9475da163/numpy-2.4.1-cp312-cp312-win32.whl", 'b6bcf39112e956594b3331316d90c90c90fb961e39696bda97b89462f5f3943f'),
    @('Pillow', "$pypi/8f/c8/993d4b7ab2e341fe02ceef9576afcf5830cdec640be2ac5bee1820d693d4/pillow-12.1.0-cp312-cp312-win32.whl", 'aa0c9cc0b82b14766a99fbe6084409972266e82f459821cd26997a488a7261a7'), $tz) }
}

function Get-Checked($name, $url, $sha, $to) {
  for ($try = 1; ; $try++) {
    try {
      $q = [Net.HttpWebRequest]::Create($url); $q.UserAgent = 'security-tool-setup'; $q.Timeout = 30000; $q.ReadWriteTimeout = 60000
      $q.Proxy = [Net.WebRequest]::GetSystemWebProxy(); $q.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials
      $r = $q.GetResponse(); $total = $r.ContentLength; $in = $r.GetResponseStream(); $out = [IO.File]::Create($to)
      try {
        $buf = New-Object byte[] 131072; $done = 0L
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
          $out.Write($buf, 0, $n); $done += $n
          $full = 30; if ($total -gt 0) { $full = [int](30 * $done / $total) }
          Write-Host -NoNewline ("`r  {0,-8} {1}{2} {3,5:N1} MB " -f $name, ('#' * $full), ('.' * (30 - $full)), ($done / 1MB))
        }
      } finally { $out.Close(); $in.Close(); $r.Close() }
      if ((Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash -ne $sha) { throw (Text2 'файл скачался с ошибкой' 'the downloaded file is damaged') }
      Write-Host ''; return
    } catch {
      Write-Host ''
      if ($try -ge 3) { throw }
      Write-Host ('  ' + (Text2 'повторяю: ' 'retrying: ') + $_.Exception.Message); Start-Sleep -Seconds (2 * $try)
    }
  }
}

$part = Join-Path $base ('setup-' + [Guid]::NewGuid().ToString('N'))
try {
  New-Item -ItemType Directory -Force -Path $part | Out-Null
  Write-Host ''
  Write-Host ('  security-tool: ' + (Text2 'первый запуск, загружаю нужное (около 35 МБ)' 'first start, downloading what is needed (about 35 MB)'))
  Write-Host ''
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $tree = Join-Path $part 'tree'; $site = Join-Path $tree 'tools\Lib\site-packages'
  foreach ($f in $files) {
    $zip = Join-Path $part ($f[0] + '.zip')
    Get-Checked $f[0] $f[1] $f[2] $zip
    $where = $site; if ($f[0] -eq 'Python') { $where = $tree }
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $where)
  }
  & (Join-Path $tree 'tools\python.exe') -s -c 'import numpy, PIL.Image, tzdata'
  if ($LASTEXITCODE -ne 0) { throw (Text2 'Python скачан, но не запускается' 'Python was downloaded but does not start') }
  Set-Content -LiteralPath (Join-Path $tree 'ready') -Value '1' -Encoding ascii
  if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }   # недоделанная прошлая попытка
  Move-Item -LiteralPath $tree -Destination $target
} catch {
  Write-Host ''
  Write-Host ('  ' + (Text2 'Не получилось: ' 'Failed: ') + $_.Exception.Message)
  Write-Host ('  ' + (Text2 'Проверь интернет (нужны nuget.org и pythonhosted.org) и запусти ещё раз.' 'Check the internet (nuget.org and pythonhosted.org are needed) and start again.'))
  exit 1
} finally { Remove-Item -LiteralPath $part -Recurse -Force -ErrorAction SilentlyContinue }
exit 0
