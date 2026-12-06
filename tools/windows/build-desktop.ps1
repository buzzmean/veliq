[CmdletBinding()]
param([string]$Output=(Join-Path $PSScriptRoot '..\..\bin\release'),[string]$Version='')
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if(!(Get-Command dotnet -ErrorAction SilentlyContinue)){throw 'Install .NET SDK 8 to build the desktop app.'}
New-Item $Output -ItemType Directory -Force|Out-Null
$Output=(Resolve-Path $Output).Path
. (Join-Path $PSScriptRoot 'release-version.ps1')
$release=Get-VeliqReleaseVersion $root
if($Version -and $Version -ne $release.Version){throw 'RELEASE_VERSION_OVERRIDE_REFUSED'}
$Version=$release.Version
& dotnet publish (Join-Path $root 'apps\desktop\Veliq.Desktop.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:PublishTrimmed=false -p:DebugType=None -p:DebugSymbols=false -p:Version=$Version -o $Output --nologo
if($LASTEXITCODE){throw 'VELIQ desktop build failed.'}
if(!(Test-Path (Join-Path $Output 'VELIQ.exe'))){throw 'VELIQ executable was not created.'}
Write-Host "Ready: $(Join-Path $Output 'VELIQ.exe')"
# Identical compatibility entry point for existing shortcuts and HKCU Run values.
Remove-Item -LiteralPath (Join-Path $Output 'NeExitLag.exe') -Force -ErrorAction SilentlyContinue
Write-Host 'Run the desktop app as a standard user authorized to access the service.'

$scripts=Join-Path $Output 'tools\windows'
New-Item -ItemType Directory -Force $scripts|Out-Null
Copy-Item (Join-Path $PSScriptRoot '*.ps1') $scripts -Force
