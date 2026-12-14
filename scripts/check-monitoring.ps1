$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../monitoring/grafana").Path
$dashboard = Get-Content "$root/dashboards/osiserv.json" -Raw -Encoding utf8 | ConvertFrom-Json
$rows = @($dashboard.panels | Where-Object type -eq 'row')
$rules = @($dashboard.panels | Where-Object type -eq 'timeseries' | ForEach-Object {
    @{record="check_panel_$($_.id)";expr=$_.targets[0].expr}
})
if ($rows.Count -ne 5 -or $rules.Count -ne 18) { throw 'Unexpected dashboard layout' }
$tmp = New-TemporaryFile
$container = $null
$previous = $env:GF_SECURITY_ADMIN_PASSWORD
try {
    $spec = @{groups=@(@{name='dashboard';rules=$rules})} | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($tmp.FullName, $spec)
    docker run --rm --network none --entrypoint /bin/promtool -v "$($tmp.FullName):/check.yml:ro" prom/prometheus:v3.5.0 check rules /check.yml
    if ($LASTEXITCODE) { throw 'Invalid PromQL' }
    $env:GF_SECURITY_ADMIN_PASSWORD = [guid]::NewGuid().ToString('N')
    $container = docker run --rm -d -p 127.0.0.1::3000 -e GF_SECURITY_ADMIN_PASSWORD -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -v "${root}/provisioning:/etc/grafana/provisioning:ro" -v "${root}/dashboards:/var/lib/grafana/dashboards:ro" grafana/grafana:12.1.0
    if ($LASTEXITCODE) { $container=$null; throw 'Grafana startup failed' }
    $address = docker port $container 3000/tcp
    $token = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("admin:$env:GF_SECURITY_ADMIN_PASSWORD"))
    $headers = @{ Authorization="Basic $token" }
    for ($i=0; $i -lt 60; $i++) {
        try {
            $result = Invoke-RestMethod "http://$address/api/dashboards/uid/osiserv" -Headers $headers -TimeoutSec 3
            if ($result.dashboard.panels.Count -eq $dashboard.panels.Count) {
                Write-Output 'Grafana loaded all panels'
                return
            }
        } catch { if ($i -eq 59) { throw } }
        Start-Sleep -Seconds 1
    }
    throw 'Missing Grafana panels'
} finally {
    if ($container) { docker stop $container | Out-Null }
    Remove-Item -LiteralPath $tmp.FullName
    $env:GF_SECURITY_ADMIN_PASSWORD = $previous
}
