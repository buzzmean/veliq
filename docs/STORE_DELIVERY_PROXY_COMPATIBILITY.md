# Store delivery compatibility — clean acceptance check

## Evidence and scope

The earlier To Do attempt failed before package bytes were downloaded. Store
reported 0x80190193 in FetchUriResponseWithAuthTicket and 0x800704CF in
GetDeviceTokenAsync. A stale failed queue entry later returned 0xEFFFFFFF from
RestartWithTelemetry. Those events alone did not establish CDN egress mismatch.

The clean test terminated WinStore.App, started it after the candidate's owned
WinINET ProxyOverride was confirmed, and verified the old failed queue entry
was gone. Microsoft Sticky Notes (9NBLGGH4QGHW), a different free application,
was acquired through UI Automation InvokePattern without injected mouse or
keyboard input. On the initial clean run Store displayed 16.59 MB / 55.30 MB
(29%) and subsequently completed installation. That temporary app was removed;
no user-created notes were present or opened.

Bounded rejection diagnostics identified additional system-account requests:
store image CDN s-microsoft.com and watson.events.data.microsoft.com. Store's
log identified store-images.s-microsoft.com. These two exact names were added
to the bypass; no wildcard *.microsoft.com or third-party CDN blanket bypass
was added. Proxy owner authentication still rejects mismatched SIDs.

Final clean run on 11 December 2026 (Moscow time):
- owned proxy enabled; exact image/Watson bypass entries confirmed;
- download progress observed (3.13 KB / 43.24 MB); Cancel invoked;
- package absent afterward;
- no new 0x80190193, 0x800704CF, 0x80072EFD or 0x80131500 events;
- OWNER_SID_MISMATCH absent both before and after the test.

The earlier full package transfer and final canceled acquisition establish
Store download compatibility on this PC. They do not prove the cause of every
historical error or a difference in public egress IPs. Background non-SID proxy
failures are not treated as Store download failures without correlation.

## Implementation

The owned WinINET fixed-proxy lease carries a bounded Store, delivery, identity,
image and telemetry bypass. Legacy empty and first Store-bypass leases remain
recognized. Foreign changes remain foreign; original-state restoration and
compare-before-write behavior are preserved. No global WinHTTP, NCSI, IPv6,
service policy or LAN change is made.

IPC diagnostics now expose bounded owner_sid_domains counters. Known Store
investigation zones retain canonical hostnames. Other public zones retain only
the last two labels; unknown/private zones are aggregated. At most 32 named
buckets plus an overflow bucket are retained. No URLs, request headers, payload,
credentials, SID or IP are retained. This evidence does not authorize requests.

## Validation and rollback

- go vet ./...: PASS.
- go test -race -count=1 -timeout 300s ./core/browserproxy ./services/client-service ./services/client-service/cmd/service: PASS (19.881s / 98.372s / 2.997s).
- Tests cover bypass scope, legacy lease recognition, foreign edits, restoration,
  diagnostic privacy boundaries, cardinality limits and concurrent updates.
- Working PC service restored before final release installation; backup SHA-256
  matched and the service was Running.
- GUI candidate 61b33abd acceptance was explicitly accepted by the owner; WPF
  scenarios were not repeated during this clean Store check.

Delivery Optimization may inherit interactive-user proxy settings through
WinHTTP automatic proxy discovery; global WinHTTP Direct is not sufficient to
infer each request's route. See [Microsoft guidance](https://learn.microsoft.com/en-us/windows/deployment/do/delivery-optimization-proxy).
