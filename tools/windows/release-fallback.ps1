# Public TLS transport pair. The service retains the original HTTPS identity.
function Get-VeliqReleaseFallback {
    [pscustomobject]@{
        Primary = 'https://146.0.77.98:8443'
        Address = '48.102.4.140:443'
    }
}
function Assert-VeliqReleaseFallback([string]$Image, [string]$ControlPlaneUrl) {
    $pair = Get-VeliqReleaseFallback
    if ($ControlPlaneUrl.TrimEnd('/') -cne $pair.Primary) { throw 'RELEASE_FALLBACK_PRIMARY_MISMATCH' }
    $imagePath = (Resolve-Path -LiteralPath $Image).Path
    Push-Location (Join-Path $PSScriptRoot '../..')
    try {
        & go run ./tools/check-release-fallback $imagePath $pair.Primary $pair.Address
        if ($LASTEXITCODE -ne 0) { throw 'RELEASE_FALLBACK_PE_MISMATCH' }
    } finally { Pop-Location }
}
