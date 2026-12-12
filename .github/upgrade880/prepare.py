"""Compose the migration test from the exact, pre-reviewed smoke fixture."""
from pathlib import Path
import hashlib

original = Path("tests/windows-tools/beta-installer-smoke.ps1").read_bytes().replace(b"\r\n", b"\n")
assert hashlib.sha1(b"blob %d\0" % len(original) + original).hexdigest() == "578e47309cc28f7688657267730c7aff9ed0e0a8"
lines = original.decode().splitlines(True)

def part(first, last):
    return "".join(lines[first-1:last])

# Keep the disposable host guards and package checks. Only the two test
# packages are accepted. Both builds use the same ephemeral CA.
script = part(1,175) + r"""
 if($env:FIXTURE_HOST -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows'){throw 'HOSTED_WINDOWS_ONLY'}
 $oldRoot=Join-Path $env:GITHUB_WORKSPACE 'old/bin/beta-installer-smoke'
 $oldPayload=Join-Path $oldRoot 'payload'
 $oldSetup=Join-Path $oldRoot 'output/VELIQ-Setup.exe'
 $oldPackage=Get-Content -Raw (Join-Path $oldPayload 'package.json')|ConvertFrom-Json
 $before=Get-Content -Raw (Join-Path $oldPayload 'public/release.json')|ConvertFrom-Json
 if($oldPackage.commit -cne 'a9ec7e92e26141c90b2e8a2f0f3ac85f41ee6d9a' -or $before.control_plane_url -cne $release.control_plane_url -or $before.probe_target -cne $release.probe_target -or $before.tcp_probe_target -cne $release.tcp_probe_target){throw 'INVALID_878_BASE'}
 if((Get-FileHash $oldSetup).Hash -cne $env:OLD_SETUP_SHA -or (Get-FileHash $setup).Hash -cne $env:SETUP_SHA){throw 'SETUP_CHANGED'}
 $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 $boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
 function Assert-Old {
  Assert-OwnedRecoveryPolicy $installed
  foreach($pair in @(@('service/veliq-service.exe',(Join-Path $installed 'veliq-service.exe')),@('gui/VELIQ.exe',(Join-Path $app 'VELIQ.exe')))){
   if((Get-FileHash (Join-Path $oldPayload $pair[0])).Hash -cne (Get-FileHash $pair[1]).Hash){throw 'OLD_BINARY_MISMATCH'}
  }
  if((Invoke-ServiceIPC 'status').version -cne '0.3.878'){throw 'OLD_IPC_VERSION'}
 }
 Invoke-OwnedInstaller $oldSetup 'install-878'
 Assert-Old
 Write-Output 'BETA_BASE878_PASS running auto IPC and hashes'
""" + part(275,309) + part(311,311) + r"""
 Assert-Old
 Write-Output 'BETA_RESTORE878_PASS previous GUI, service, package and configuration'
 if((Get-FileHash $setup).Hash -cne $env:SETUP_SHA){throw 'CANDIDATE_CHANGED'}
""" + part(365,406) + r"""
 if((Invoke-ServiceIPC 'status').version -cne '0.3.880'){throw 'NEW_IPC_VERSION'}
 if((Get-CimInstance Win32_OperatingSystem).LastBootUpTime -ne $boot){throw 'BOOT_CHANGED'}
 Write-Output 'BETA_MIGRATION880_PASS IPC and no reboot'
 # Separate loopback client. Confirm service continuity, not installed-app traffic.
 $svcBefore=Assert-OwnedRecoveryFixture $installed
 $born=(Get-Process -Id $svcBefore.ProcessId).StartTime.Ticks
 $probeResult=& go test -mod=readonly -count=1 -timeout=40s -json -run '^TestOneClientLinkCycle$' ./core/controlclient
 if($LASTEXITCODE -ne 0){throw 'LINK_CYCLE_FAILED'}
 $passedCycle=@($probeResult | ForEach-Object {$_ | ConvertFrom-Json} | Where-Object {$_.Action -eq 'pass' -and $null -ne $_.PSObject.Properties['Test'] -and $_.Test -ceq 'TestOneClientLinkCycle'})
 if($passedCycle.Count -ne 1){throw 'LINK_TEST_NOT_RUN'}
 $svcAfter=Assert-OwnedRecoveryFixture $installed
 if($svcBefore.ProcessId -ne $svcAfter.ProcessId -or (Get-Process -Id $svcAfter.ProcessId).StartTime.Ticks -ne $born -or (Invoke-ServiceIPC 'status').version -cne '0.3.880'){throw 'SERVICE_CHANGED_DURING_LINK_CHECK'}
 Write-Output 'BETA_LINK_CYCLE_PASS independent client and same running service'
""" + part(407,416) + part(435,475) + """
Write-Output 'BETA_CLEANUP880_PASS disposable installation removed'
"""
Path("tests/windows-tools/migration-smoke.ps1").write_text(script, encoding="utf-8-sig")
