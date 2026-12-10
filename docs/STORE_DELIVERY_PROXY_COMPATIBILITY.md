# Store delivery compatibility candidate — verification incomplete

## Observed failure and limits of attribution

In the Windows Store log, installation of Microsoft To Do (9NBLGGH5R558)
failed with zero downloaded bytes. HTTP 403 / 0x80190193 occurred in
`FetchUriResponseWithAuthTicket` against
`displaycatalog-caching.bigcatalog-frontdoor-prod.commerce.microsoft.com`,
before a package CDN download. `RetryDirectDownloadViaWUAsync` also reported
403. The UI surfaced 0x80131500. Separately, 0x800704CF was logged in
`TokenBrokerIdentityProvider.GetDeviceTokenAsync` while obtaining a device token.

The system reported IPv4 Internet, IPv6 NoTraffic, with IPv6 bindings enabled.
No NCSI event was found in the original failure interval. These observations do
not establish an IPv6/NCSI defect. InstallService was running; DoSvc was stopped
at the later observation, which alone does not establish a service fault.

`netsh winhttp show proxy` reported Direct. That is not proof of the route used
by every system request: Delivery Optimization can use WinHTTP automatic proxy
discovery with interactive-user settings. See
[Microsoft proxy guidance](https://learn.microsoft.com/en-us/windows/deployment/do/delivery-optimization-proxy).

The VELIQ owner proxy had an `OWNER_SID_MISMATCH` rejection in its live counters.
`core/browserproxy/proxy.go` sends HTTP 403 on this authorization failure, before
opening the origin connection. The owner-scoped listener is incompatible with a
system-account Store/identity service that inherits that proxy. A new public
metadata request to the same catalog host, with explicit proxy bypass, returned
HTTP 200 from the local machine.

This establishes a concrete local-proxy failure mechanism and direct catalog
reachability. It does NOT prove that every original 403 or the token broker's
0x800704CF had that cause: no time-correlated successful acquisition comparison
was completed. Different public exit IPs were not measured or established; no
packet capture containing credentials or signed download URLs was collected.

## Candidate change

The owned WinINET fixed-proxy state now includes a narrow bypass list for Store
catalog, commerce, delivery, Windows Update, connectivity probes and specific
Microsoft identity endpoints. WinINET and WinHTTP auto-discovery consumers can
use the OS route for this chain. The proxy's owner-SID authorization is unchanged.
No global WinHTTP, NCSI, IPv6, Windows service policy or LAN setting is modified.

Lease recognition accepts exactly the new bypass string or the legacy empty
string. Arbitrary user/administrator bypass changes remain foreign. Existing
compare-before-write and original-state restoration remain in place.

## Validation

- `go vet ./...`: PASS.
- `go test -race -count=1 -timeout 300s ./core/browserproxy ./services/client-service ./services/client-service/cmd/service`: PASS (24.340s / 145.000s / 6.015s).
- Tests verify bounded endpoint scope, legacy lease recognition, foreign edits
  and restoration of the original bypass state.
- Temporary Windows service candidate SHA-256:
  `42dd32600a6fceb72dd169315033b011a3f79862d813edcc9615796d25fad348`.
  Live readback confirmed proxy enabled and Store/Delivery/Identity exceptions
  present. Stopping this candidate disabled its proxy and removed its bypass.
- Real Store package download and cancellation after progress: NOT VERIFIED.
  Input resumed after a four-second idle interval and automation refused the
  Store click; no successful retry was performed with this candidate.

## Separate GUI candidate

The already-built `61b33abd69cb3d6abaf9dfdb881c674c974ec450` service was exercised
through the authenticated live IPC client. A temporary non-running application
profile accepted DIRECT and AUTO; response and readback matched. Invalid profile
mode returned `request_failed` / `PROFILE_INVALID`; the UDP request returned
`GAME_UDP_EXACT_EXECUTABLE_REQUIRED_OR_CAPACITY`. Request IDs survived, rejected
write left AUTO intact, and the fixture profile was deleted with original profile
count restored. No IPC secret was displayed or copied into this repository.

The three real WPF window scenarios remain unverified. Repeated bounded
GetLastInputInfo checks found ongoing input; the one observed four-second idle
interval did not remain free. Unit/native fixture results are not substituted
for this live acceptance check. No main merge or release approval follows from
this report.
