# Runs inside a network-only logon session of a test user: every client here authenticates with the Windows
# Kerberos package (SSPI) and the credentials of that session. Writes what it saw to <Out>\result.json.
param([string]$Base, [string]$Out)
$ErrorActionPreference = 'Continue'
$result = [ordered]@{}
$hostName = ([uri]$Base).Host

$result.klist = (& "$env:SystemRoot\System32\klist.exe" get "HTTP/$hostName" 2>&1) -join "`n"

function Get-Curl([string]$path, [string[]]$extra) {
    $body = Join-Path $Out 'body.json'
    Remove-Item $body -ErrorAction SilentlyContinue
    $status = & curl.exe -s -o $body -w '%{http_code}' -b "$Out\jar" -c "$Out\jar" @extra "$Base$path"
    @{ status = $status; body = (Get-Content $body -Raw -ErrorAction SilentlyContinue) }
}
$result.curlSso = (Get-Curl '/sso/' @('--negotiate', '-u', ':')).status
$result.curlMe = (Get-Curl '/api/v2/auth/me' @()).body
$result.curlSearch = (Get-Curl '/api/v2/search?q=windowsssodoc&num=50' @()).body

try {
    Invoke-WebRequest "$Base/sso/" -UseDefaultCredentials -AllowUnencryptedAuthentication -SessionVariable session -UseBasicParsing | Out-Null
    $result.dotnetMe = (Invoke-WebRequest "$Base/api/v2/auth/me" -WebSession $session -UseBasicParsing).Content
} catch { $result.dotnetMe = "failed: $($_.Exception.Message)" }

$result | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 "$Out\result.json"
