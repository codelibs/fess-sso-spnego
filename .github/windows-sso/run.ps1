# Functional test of Fess with sso.type=spnego on a Windows runner, with Windows' own Kerberos clients.
# There is no domain controller: the realm is served by a test KDC, the groups by a test directory, and the
# runner is told about the realm with ksetup. A user is signed in with a network-only logon session
# (as "runas /netonly"), so this is not a domain-joined desktop and no Group Policy is involved.
# Expects FESS_HOME and OPENSEARCH_HOME.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
. "$here\netonly.ps1"
$realm = 'EXAMPLE.TEST'
$hostName = 'fess.example.test'
$base = "http://${hostName}:8080"
$password = 'T1!' + [guid]::NewGuid().ToString('N')
$otherPassword = 'T2!' + [guid]::NewGuid().ToString('N')
Write-Output "::add-mask::$password"
Write-Output "::add-mask::$otherPassword"
$work = Join-Path $env:RUNNER_TEMP 'sso'
New-Item -ItemType Directory -Force $work | Out-Null
# the network-only session runs as the same local user, in another logon session
icacls $work /grant 'Everyone:(OI)(CI)F' | Out-Null

$script:failed = 0
function Check([string]$id, [bool]$ok, [string]$what, [string]$detail = '') {
    if ($ok) { Write-Output "PASS $id $what" } else { Write-Output "FAIL $id $what $detail"; $script:failed++ }
}
function Wait-Http([string]$url, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) { try { return Invoke-RestMethod $url } catch { Start-Sleep 2 } }
    throw "$url is not available after $seconds seconds."
}

# --- the realm, as Windows sees it
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 $hostName kdc.example.test"
ksetup /addkdc $realm kdc.example.test | Out-Null
ksetup /addhosttorealmmap .example.test $realm | Out-Null

# --- test KDCs (the second one answers for the same realm with its own keys) and the directory
mvn -q -B -f "$here\pom.xml" dependency:copy-dependencies "-DoutputDirectory=$work\lib"
$cp = "$work\lib\*"
function Start-Java([string]$name, [string[]]$arguments) {
    Start-Process java -PassThru -NoNewWindow -ArgumentList (@('-Dorg.slf4j.simpleLogger.defaultLogLevel=info', '-cp', $cp) + $arguments) `
        -RedirectStandardOutput "$env:RUNNER_TEMP\$name.out" -RedirectStandardError "$env:RUNNER_TEMP\$name.err"
}
$env:TEST_PASSWORD = $password
Start-Java 'kdc' @("$here\TestKdc.java", "$work\kdc", '88', $realm, "HTTP/$hostName", 'alice', 'bob') | Out-Null
Start-Java 'directory' @("$here\TestDirectory.java", '1389') | Out-Null
$env:TEST_PASSWORD = $otherPassword
Start-Java 'otherkdc' @("$here\TestKdc.java", "$work\otherkdc", '8888', $realm, "HTTP/$hostName", 'alice') | Out-Null
for ($i = 0; $i -lt 90 -and -not ((Test-Path "$work\kdc\ready") -and (Test-Path "$work\otherkdc\ready")); $i++) { Start-Sleep 2 }
if (-not (Test-Path "$work\kdc\ready")) { throw 'the KDC did not start' }

# --- Fess configuration, with Windows paths
$classes = "$env:FESS_HOME\app\WEB-INF\classes"
function Write-Krb5([string]$name, [int]$port) {
    "[libdefaults]`n default_realm = $realm`n udp_preference_limit = 1`n[realms]`n $realm = {`n  kdc = 127.0.0.1:$port`n }`n" |
        Set-Content -Encoding ascii "$classes\$name"
}
Write-Krb5 'krb5.conf' 88
Write-Krb5 'krb5-other.conf' 8888
$keytab = ([uri]"$work\kdc\service.keytab").AbsoluteUri
@"
spnego-client {
    com.sun.security.auth.module.Krb5LoginModule required;
};
spnego-server {
    com.sun.security.auth.module.Krb5LoginModule required
    useKeyTab=true
    keyTab="$keytab"
    principal="HTTP/$hostName@$realm"
    storeKey=true
    isInitiator=false;
};
"@ | Set-Content -Encoding ascii "$classes\auth_login.conf"
New-Item -ItemType Directory -Force "$env:FESS_HOME\app\WEB-INF\conf" | Out-Null
$systemProperties = "$env:FESS_HOME\app\WEB-INF\conf\system.properties"
@"
sso.type=spnego
login.required=true
spnego.krb5.conf=krb5.conf
spnego.login.conf=auth_login.conf
spnego.login.client.module=spnego-client
spnego.login.server.module=spnego-server
spnego.allow.basic=true
spnego.allow.unsecure.basic=true
spnego.allow.localhost=false
ldap.initial.context.factory=com.sun.jndi.ldap.LdapCtxFactory
ldap.security.authentication=simple
ldap.provider.url=ldap://127.0.0.1:1389
ldap.base.dn=dc=example,dc=test
ldap.security.principal=%s@example.test
ldap.admin.security.principal=cn=Directory Manager
ldap.admin.security.credentials=$password
ldap.account.filter=(&(objectClass=user)(sAMAccountName=%s))
ldap.memberof.attribute=memberOf
"@ | Set-Content -Encoding ascii $systemProperties

Start-Process "$env:OPENSEARCH_HOME\bin\opensearch.bat" -WorkingDirectory $env:OPENSEARCH_HOME `
    -RedirectStandardOutput "$env:RUNNER_TEMP\opensearch.out" -RedirectStandardError "$env:RUNNER_TEMP\opensearch.err"
Wait-Http 'http://localhost:9200/_cluster/health?wait_for_status=yellow&timeout=1s' 240 | Out-Null
Start-Process "$env:FESS_HOME\bin\fess.bat" -ArgumentList '-s' -WorkingDirectory $env:FESS_HOME `
    -RedirectStandardOutput "$env:RUNNER_TEMP\fess.out" -RedirectStandardError "$env:RUNNER_TEMP\fess.err"
Wait-Http 'http://localhost:8080/api/v2/health' 240 | Out-Null

# --- one document per permission, so a result list is the permission set
$index = (Invoke-RestMethod 'http://localhost:9200/_cat/aliases/fess.update?h=index').Trim().Split("`n")[0].Trim()
$bulk = ''
$documents = [ordered]@{ 'alice-only' = '1alice'; 'bob-only' = '1bob'; 'sales-only' = '2sales'; 'dev-only' = '2dev'; 'sales-not-alice' = '2sales","D1alice' }
foreach ($title in $documents.Keys) {
    $bulk += "{`"index`":{`"_index`":`"$index`",`"_id`":`"$title`"}}`n"
    $bulk += "{`"doc_id`":`"$title`",`"url`":`"http://example.test/$title`",`"title`":`"$title`",`"content`":`"windowsssodoc $title`",`"digest`":`"$title`",`"role`":[`"$($documents[$title])`"],`"lang`":`"en`",`"mimetype`":`"text/html`",`"filetype`":`"html`",`"content_length`":100,`"boost`":1.0,`"created`":`"2026-01-01T00:00:00.000Z`",`"timestamp`":`"2026-01-01T00:00:00.000Z`",`"last_modified`":`"2026-01-01T00:00:00.000Z`",`"host`":`"example.test`",`"site`":`"example.test`",`"label`":[],`"anchor`":[],`"favorite_count`":0,`"click_count`":0}`n"
}
$indexed = Invoke-RestMethod 'http://localhost:9200/_bulk?refresh=true' -Method Post -ContentType 'application/x-ndjson' -Body $bulk
if ($indexed.errors) { throw 'the test documents could not be indexed' }

# --- helpers
$audit = "$env:FESS_HOME\logs\audit.log"
function Get-AuditCount { if (Test-Path $audit) { @(Get-Content $audit).Count } else { 0 } }
function Get-Logins([int]$mark) { @(Get-Content $audit -Encoding utf8 | Select-Object -Skip $mark | Where-Object { $_ -match "action:LOGIN`t" }) }
function Get-User([string]$json) {
    try { $me = ($json | ConvertFrom-Json).response } catch { return '' }
    if (-not $me.authenticated) { return '' }
    if ($me.user.user_id) { $me.user.user_id } else { $me.user.name }
}
function Get-Titles([string]$json) { try { (@(($json | ConvertFrom-Json).response.data.title) | Sort-Object) -join ',' } catch { '?' } }
function Invoke-AsUser([string]$user) {
    $out = Join-Path $work "client-$user"
    Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $out | Out-Null
    $pwsh = (Get-Process -Id $PID).Path
    Start-NetOnly $user $realm $password "`"$pwsh`" -NoProfile -ExecutionPolicy Bypass -File `"$here\client.ps1`" -Base $base -Out `"$out`"" | Out-Null
    for ($i = 0; $i -lt 90 -and -not (Test-Path "$out\result.json"); $i++) { Start-Sleep 2 }
    Start-Sleep 1
    Get-Content "$out\result.json" -Raw | ConvertFrom-Json
}
$expected = @{ alice = 'alice-only,sales-only'; bob = 'bob-only,dev-only' }

# --- Windows' Kerberos clients
foreach ($user in 'alice', 'bob') {
    $r = Invoke-AsUser $user
    Check "$user-1" ($r.klist -match 'retrieved successfully') "$user`: klist.exe obtains a service ticket for Fess" $r.klist
    Check "$user-2" ((Get-User $r.curlMe) -eq $user) "$user`: curl.exe (SSPI) signs in with Negotiate" "status=$($r.curlSso) me=$($r.curlMe)"
    $titles = Get-Titles $r.curlSearch
    Check "$user-3" ($titles -eq $expected[$user]) "$user`: the search returns what the user and the group may read" "got=$titles"
    Check "$user-4" ((Get-User $r.dotnetMe) -eq $user) "$user`: .NET (Invoke-WebRequest -UseDefaultCredentials) signs in" $r.dotnetMe
}

# --- without a ticket of the realm
$status = curl.exe -s -o NUL -w '%{http_code}' $base/sso/
Check 'anon-1' ($status -eq '401') 'an anonymous request is challenged' "status=$status"
$mark = Get-AuditCount
curl.exe -s -o NUL --negotiate -u : -c "$work\runner.jar" -b "$work\runner.jar" $base/sso/
$me = (curl.exe -s -b "$work\runner.jar" $base/api/v2/auth/me) -join ''
Check 'anon-2' ((Get-User $me) -eq '') 'the account of the runner, which has no ticket of the realm, is not signed in' $me

# --- Microsoft Edge
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
Write-Output "Edge $((Get-Item $edge).VersionInfo.ProductVersion)"
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
function Start-Edge([string]$profileName) {
    $mark = Get-AuditCount
    Start-NetOnly 'alice' $realm $password "`"$edge`" --headless=new --disable-gpu --no-first-run --user-data-dir=`"$work\$profileName`" --remote-debugging-port=0 $base/sso/" | Out-Null
    for ($i = 0; $i -lt 20 -and -not (Get-Logins $mark); $i++) { Start-Sleep 2 }
    Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 3
    Get-Logins $mark
}
New-Item -Force $policy | Out-Null
Set-ItemProperty $policy AuthServerAllowlist $hostName
$logins = @(Start-Edge 'edge-allowed')
Check 'edge-1' ([bool]($logins -match "user:alice`t")) 'Edge signs in without a prompt when the host is in AuthServerAllowlist' "logins=$($logins.Count)"
Remove-ItemProperty $policy AuthServerAllowlist
$logins = @(Start-Edge 'edge-default')
Check 'edge-2' ($logins.Count -eq 0) 'Edge sends no ticket to the host without that policy (hosts-file name, not an intranet zone)' ($logins -join ' ')

# --- Basic authentication
function Invoke-Basic([string]$user, [string]$secret) {
    Remove-Item "$work\basic.jar" -ErrorAction SilentlyContinue
    $header = 'Authorization: Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${user}:$secret"))
    $status = curl.exe -s -o NUL -w '%{http_code}' -c "$work\basic.jar" -b "$work\basic.jar" -H $header $base/sso/
    $me = (curl.exe -s -b "$work\basic.jar" $base/api/v2/auth/me) -join ''
    @{ status = $status; user = (Get-User $me) }
}
$r = Invoke-Basic 'alice' $password
Check 'basic-1' ($r.user -eq 'alice') 'Basic: the password of the realm signs in' "status=$($r.status)"
$r = Invoke-Basic 'alice' 'wrong-password'
Check 'basic-2' ($r.status -eq '401' -and $r.user -eq '') 'Basic: a wrong password is refused' "status=$($r.status) user=$($r.user)"

# --- another KDC answers for the realm: only one holding the key of Fess may vouch for a password
(Get-Content $systemProperties) -replace '^spnego\.krb5\.conf=.*', 'spnego.krb5.conf=krb5-other.conf' | Set-Content -Encoding ascii $systemProperties
Start-Sleep 10
curl.exe -s -o NUL $base/sso/
Start-Sleep 3
$r = Invoke-Basic 'alice' $otherPassword
Check 'basic-3' ($r.status -eq '401' -and $r.user -eq '') 'Basic: a password only a KDC without the key of Fess accepts is refused' "status=$($r.status) user=$($r.user)"
$refusal = Get-ChildItem "$env:FESS_HOME\logs", $env:RUNNER_TEMP -File | Select-String -SimpleMatch 'Basic Auth refused' | Select-Object -First 1
Check 'basic-4' ([bool]$refusal) 'Basic: and the refusal is logged with its reason'
if ($refusal) { Write-Output "logged in $($refusal.Filename)" }

Write-Output "failed=$script:failed"
exit [int]($script:failed -gt 0)
