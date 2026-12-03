$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$realm = 'EXAMPLE.TEST'
$hostName = 'fess.example.test'
$password = 'T1!' + [guid]::NewGuid().ToString('N')
Write-Output "::add-mask::$password"
$env:TEST_PASSWORD = $password
$work = Join-Path $env:RUNNER_TEMP 'kdc'

Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "`n127.0.0.1 $hostName kdc.example.test"
ksetup /addkdc $realm kdc.example.test
ksetup /addhosttorealmmap .example.test $realm
ksetup

mvn -q -B -f "$here\pom.xml" dependency:copy-dependencies "-DoutputDirectory=$here\lib"
$cp = "$here\lib\*"
$kdc = Start-Process java -PassThru -NoNewWindow -ArgumentList '-cp', $cp, "$here\TestKdc.java", $work, $realm, "HTTP/$hostName", 'alice' -RedirectStandardOutput "$work-kdc.out" -RedirectStandardError "$work-kdc.err"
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

"--- curl.exe (SSPI) with explicit credentials"
curl.exe --version | Select-Object -First 3
curl.exe -s -i --negotiate -u "alice@${realm}:$password" $url
"--- curl.exe with the default credentials of the runner account (no ticket expected)"
curl.exe -s -i --negotiate -u : $url
"--- Invoke-WebRequest with a credential"
$secure = ConvertTo-SecureString $password -AsPlainText -Force
try { (Invoke-WebRequest $url -Credential (New-Object pscredential "$realm\alice", $secure) -AllowUnencryptedAuthentication -UseBasicParsing).Content } catch { "failed: $($_.Exception.Message)" }

"--- Edge in a network-only logon session of alice, with the AuthServerAllowlist policy"
. "$here\netonly.ps1"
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

"--- klist"
klist
foreach ($f in "$work-acc.out", "$work-acc.err", "$work-kdc.err") { "=== $f"; Get-Content $f -Tail 40 -ErrorAction SilentlyContinue }
Stop-Process -Id $kdc.Id, $acc.Id -Force -ErrorAction SilentlyContinue
