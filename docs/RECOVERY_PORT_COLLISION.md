# Recovery port collision

The Edge/Chrome silent-policy fixture used an unbound literal recovery address
ending in port 54123. The OS could allocate that port to the dynamic primary
proxy. `ChromeArgumentsWithRecovery` correctly rejects identical endpoints;
Edge maps that error to `EDGE_CONFIGURATION_INVALID`. This is a deterministic
code path explaining a possible intermittent failure, not a reconstruction of
the original failed run's socket table.

Fixtures now reserve an actual IPv4 loopback socket with port 0 and retain it
through test cleanup. Edge prepare tests use the same helper. This removes the
choose-free-port/close/rebind race. Pure PAC serialization tests may still use
literal addresses because they do not bind sockets.

In production, a persisted recovery port can be occupied by a primary proxy or
another listener after restart. `ListenRecovery` retries binding once using
`127.0.0.1:0` only on address-in-use (`EADDRINUSE`, Windows `WSAEADDRINUSE`). It
does not close the occupying socket, relax owner authorization, ignore access
errors, or accept malformed/non-loopback addresses. The actual bound address is
returned in the existing helper handshake. The GUI compares it with service
state before preparing the browser policy; an old PAC is not silently rewritten
by the listener. Restarted recovery may therefore require the usual browser
activation/reconciliation before the new secondary address is used.

Tests force an occupied port, verify two distinct reserved sockets and successful
configuration, and check that invalid addresses are still rejected. The Windows
test caught a portability detail: Winsock returns errno 10048 rather than Go's
portable EADDRINUSE value. The explicit Windows check covers that case.

Validation commands:

```text
go test -race -count=1 -timeout 120s ./core/browserproxy
go test -race -count=1 -timeout 300s ./services/client-service ./services/client-service/cmd/service
```

This changes source and tests on `fix/uwp-loopback-store`. It does not deploy the
new recovery implementation or merge into main.
