param([string]$Python = 'python')

$ErrorActionPreference = 'Stop'
$wanted = 'a1b2c3d4e5f6'
$exact = $wanted + ('2' * 52)
$path = Join-Path $PSScriptRoot '..'
Push-Location $path
try {
  $code = 'from quiet_port.deployment.standalone import powershell_command; print(powershell_command([13389],container_id="a1b2c3d4e5f6",instance="quiet-port-demo",admin_port=18486))'
  $text = & $Python -c $code
  if ($LASTEXITCODE -ne 0) {throw 'Could not generate PowerShell command'}
} finally {Pop-Location}
$script = [scriptblock]::Create(($text -join "`n"))

function docker {
  $a = $args -join ' '
  $global:LASTEXITCODE = 0
  if ($a -eq 'ps -q') {
    if ($script:scenario -eq 'port-conflict') {'deadbeefc001'}
    $wanted
  } elseif ($a -like 'inspect --type container --format*') {
    '"/other-instance" {"13389/tcp":[{"HostIp":"127.0.0.1","HostPort":"13389"}]}'
  } elseif ($a -like 'inspect --type container*') {
    if ($script:scenario -eq 'stale') {
      $global:LASTEXITCODE = 1
      return
    }
    $name = if ($script:scenario -eq 'other-name') {'quiet-port-standalone'} else {'quiet-port-demo'}
    $vault = if ($script:scenario -eq 'other-vault') {'quiet-port-standalone-data'} else {'quiet-port-demo-data'}
    @(@{
      Id=$exact; Name="/$name";
      Config=@{Image='ghcr.io/alexmishiev/quiet-port:v1.0.1';Labels=@{'com.docker.compose.project'=$name;'com.docker.compose.service'='gateway'}};
      HostConfig=@{PortBindings=@{'8080/tcp'=@(@{HostIp='127.0.0.1';HostPort='18486'});'13389/tcp'=@(@{HostIp='127.0.0.1';HostPort='13389'});'13389/udp'=@(@{HostIp='127.0.0.1';HostPort='13389'})}};
      Mounts=@(@{Type='volume';Destination='/data';Name=$vault})
    }) | ConvertTo-Json -Depth 12
  } elseif ($a -like 'run --rm*') {
    if ($a -notlike '*--instance quiet-port-demo --admin-port 18486*') {throw 'Wrong generator target'}
    '{"name":"quiet-port-demo"}'
  } elseif ($a -like 'compose*ps -q gateway') {
    if ($script:scenario -eq 'other-compose') {'9911aabbccdd'} else {$exact}
  } elseif ($a -like 'compose*up -d*') {
    if ($a -notlike 'compose -p quiet-port-demo *') {throw 'Wrong Compose project'}
    $script:calledUp = $true
    $script:upCount++
    if ($script:scenario -eq "apply-failed" -and $script:upCount -eq 1) { $global:LASTEXITCODE=1 }
  } else { throw "Unexpected Docker command: $a" }
}

foreach ($scenario in @('stale','other-name','other-vault','other-compose','port-conflict','apply-failed','matching')) {
  $script:calledUp = $false
  $script:upCount = 0
  $failed = $false
  try { & $script } catch { $failed = $true }
  if ($scenario -eq 'matching') {
    if ($failed -or -not $script:calledUp) {throw 'Matching instance did not reach the guarded apply step'}
  } elseif ($scenario -eq 'apply-failed') {
    if (-not $failed -or $script:upCount -ne 2) {throw 'Apply failure did not restore the previous layout'}
  } elseif (-not $failed -or $script:calledUp) {
    throw "Wrong or stale instance reached apply: $scenario"
  }
}
'PASS: generated PowerShell refuses stale ID, wrong name, wrong volume, and wrong Compose target, and occupied port; restores bindings when apply fails'
