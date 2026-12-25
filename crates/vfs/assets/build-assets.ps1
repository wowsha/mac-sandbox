# Rebuilds the compiled VFS compatibility assets from their source texts.
#   magic.mgc     : guest /usr/bin/file 5.41 (file -C -m) on file/magic
#   terminfo/*    : host ncurses tic 6.6.20251230 (tic -x -o ...) on terminfo/terminfo.src
# The temporary data/output directories live under the host temp directory and
# are removed after a successful build.
param(
    [string]$Runner = (Join-Path $PSScriptRoot '..\..\..\target\release\macsandbox-run.exe'),
    [string]$Userland = $env:MACSANDBOX_ASSET_USERLAND,
    [string]$CacheDir = $env:MACSANDBOX_ASSET_CACHE,
    [string]$Tic = 'C:\Program Files\Git\usr\bin\tic.exe'
)
$ErrorActionPreference = 'Stop'
$assets = (Resolve-Path $PSScriptRoot).Path
if (-not (Test-Path $Runner)) { throw "Runner not found: $Runner (pass -Runner)" }
if (-not $Userland -or -not (Test-Path $Userland)) { throw 'Pass -Userland <extracted guest root> or set MACSANDBOX_ASSET_USERLAND' }
if (-not $CacheDir -or -not (Test-Path $CacheDir)) { throw 'Pass -CacheDir <dyld cache dir> or set MACSANDBOX_ASSET_CACHE' }
if (-not (Test-Path $Tic)) { throw "tic not found: $Tic (pass -Tic)" }

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('macsandbox-assets-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    $data = Join-Path $tmp 'data'
    $guestTmp = Join-Path $data 'private\tmp'
    New-Item -ItemType Directory -Force -Path $guestTmp | Out-Null
    Copy-Item (Join-Path $assets 'file\magic') (Join-Path $guestTmp 'magic')
    & $Runner --userland $Userland --cache-dir $CacheDir --data-dir $data --uid 0 --gid 0 `
        (Join-Path $Userland 'bin\sh') -c 'cd /private/tmp && /usr/bin/file -C -m /private/tmp/magic'
    if ($LASTEXITCODE -ne 0) { throw "file -C failed with exit $LASTEXITCODE" }
    Copy-Item -Force (Join-Path $guestTmp 'magic.mgc') (Join-Path $assets 'file\magic.mgc')

    $tout = Join-Path $tmp 'terminfo-out'
    & $Tic -x -o $tout (Join-Path $assets 'terminfo\terminfo.src')
    if ($LASTEXITCODE -ne 0) { throw "tic failed with exit $LASTEXITCODE" }
    $tdir = Join-Path $assets 'terminfo'
    Get-ChildItem $tdir -Directory | Remove-Item -Recurse -Force
    Copy-Item -Recurse -Force (Join-Path $tout '*') $tdir
    Write-Host 'Rebuilt file/magic.mgc and terminfo entries.'
}
finally {
    if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
}
