$ErrorActionPreference = 'Stop'
$raysRoot = Split-Path $PSScriptRoot -Parent
$raysDeps = Join-Path $raysRoot '.artifacts/windows-vpn-deps'
$raysDll = Join-Path $raysDeps 'wintun/bin/amd64/wintun.dll'
$raysDllHash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
if ((Test-Path -LiteralPath $raysDll) -and (Get-FileHash -LiteralPath $raysDll).Hash -eq $raysDllHash) { exit 0 }
New-Item -ItemType Directory -Path $raysDeps -Force | Out-Null
$raysZip = Join-Path $raysDeps 'wintun.zip'
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $raysZip -UseBasicParsing
if ((Get-FileHash -LiteralPath $raysZip).Hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') { throw 'Official Wintun archive hash mismatch' }
Expand-Archive -LiteralPath $raysZip -DestinationPath $raysDeps -Force
if ((Get-FileHash -LiteralPath $raysDll).Hash -ne $raysDllHash) { throw 'Wintun DLL hash mismatch' }
if ((Get-AuthenticodeSignature -LiteralPath $raysDll).Status -ne 'Valid') { throw 'Wintun signature validation failed' }
