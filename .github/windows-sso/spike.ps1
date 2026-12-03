$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$realm = 'EXAMPLE.TEST'
$hostName = 'fess.example.test'
$password = 'T1!' + [guid]::NewGuid().ToString('N')
Write-Output "::add-mask::$password"
$env:TEST_PASSWORD = $password
$work = Join-Path $env:RUNNER_TEMP 'kdc'

Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 $hostName kdc.example.test"
Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters -Name LogLevel -Value 1 -Type DWord -ErrorAction SilentlyContinue
ksetup /addkdc $realm kdc.example.test
ksetup /addhosttorealmmap .example.test $realm
ksetup
reg query HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains /s

mvn -q -B -f "$here\pom.xml" dependency:copy-dependencies "-DoutputDirectory=$here\lib"
$cp = "$here\lib\*"
$kdc = Start-Process java -PassThru -NoNewWindow -ArgumentList '-Dorg.slf4j.simpleLogger.defaultLogLevel=info', '-cp', $cp, "$here\TestKdc.java", $work, $realm, "HTTP/$hostName", 'alice' -RedirectStandardOutput "$work-kdc.out" -RedirectStandardError "$work-kdc.err"
for ($i = 0; $i -lt 60 -and -not (Test-Path "$work\ready"); $i++) { Start-Sleep 2 }
"kdc ready: $(Test-Path "$work\ready")"

$keytab = ([uri]"$work\service.keytab").AbsoluteUri
@"
[libdefaults]
 default_realm = $realm
[realms]
 $realm = {
  kdc = 127.0.0.1:88
 }
"@ | Set-Content -Encoding ascii "$work\krb5.conf"
$acc = Start-Process java -PassThru -NoNewWindow -ArgumentList "-Djava.security.krb5.conf=$work\krb5.conf", "$here\Acceptor.java", $keytab, "HTTP/$hostName@$realm" -RedirectStandardOutput "$work-acc.out" -RedirectStandardError "$work-acc.err"
Start-Sleep 15
$url = "http://${hostName}:8099/"

"port 88 reachable: $((Test-NetConnection kdc.example.test -Port 88).TcpTestSucceeded)"
. "$here\netonly.ps1"
function Show-NetOnlyTicket([string]$label) {
    "--- klist get in a network-only logon session of alice ($label)"
    $out = "$env:RUNNER_TEMP\klist-$label.txt"
    try { Start-NetOnly 'alice' $realm $password "cmd.exe /c `"$env:SystemRoot\System32\klist.exe get HTTP/$hostName > `"$out`" 2>&1`"" | Out-Null } catch { "netonly failed: $($_.Exception.Message)" }
    Start-Sleep 8
    Get-Content $out -ErrorAction SilentlyContinue
}
Show-NetOnlyTicket 'plain'
"--- curl.exe with REALM\user"
curl.exe -s -i --negotiate -u "$realm\alice:$password" $url
"--- curl.exe (SSPI) with explicit credentials"
curl.exe --version | Select-Object -First 3
curl.exe -s -i --negotiate -u "alice@${realm}:$password" $url
"--- curl.exe with the default credentials of the runner account (no ticket expected)"
curl.exe -s -i --negotiate -u : $url
"--- Invoke-WebRequest with a credential"
$secure = ConvertTo-SecureString $password -AsPlainText -Force
try { (Invoke-WebRequest $url -Credential (New-Object pscredential "$realm\alice", $secure) -AllowUnencryptedAuthentication -UseBasicParsing).Content } catch { "failed: $($_.Exception.Message)" }

"--- Edge in a network-only logon session of alice, with the AuthServerAllowlist policy"
New-Item -Force HKLM:\SOFTWARE\Policies\Microsoft\Edge | Out-Null
Set-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Edge AuthServerAllowlist $hostName
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
"edge: $(Test-Path $edge) $((Get-Item $edge).VersionInfo.ProductVersion)"
try {
    $id = Start-NetOnly 'alice' $realm $password "`"$edge`" --headless=new --disable-gpu --no-first-run --user-data-dir=`"$env:RUNNER_TEMP\edge-alice`" --remote-debugging-port=9333 $url"
    "edge process $id"
    Start-Sleep 25
} catch { "netonly failed: $($_.Exception.Message)" }
Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force

"--- Kerberos events"
Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Security-Kerberos' } -MaxEvents 10 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) $($_.Message -replace '\s+', ' ')" }
foreach ($f in "$work-acc.out", "$work-kdc.out", "$work-kdc.err") { "=== $f"; Get-Content $f -Tail 40 -ErrorAction SilentlyContinue }
Stop-Process -Id $kdc.Id, $acc.Id -Force -ErrorAction SilentlyContinue
