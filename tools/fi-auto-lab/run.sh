#!/usr/bin/env bash
# Runs only the loopback-only fixture test; never builds a release binary.
set -euo pipefail
cd "$(dirname "$0")/../.."
d="$(mktemp -d)"
trap 'rm -rf -- "$d"' EXIT
python3 - "$d" <<'PY'
import json, pathlib, sys
d=pathlib.Path(sys.argv[1])
src=pathlib.Path('services/relay/server.go').resolve()
s=src.read_text()
needle='c, e := d.DialContext(ctx, map[byte]string{protocol.UDP: "udp", protocol.TCP: "tcp"}[o.Kind], o.Destination.String())'
assert s.count(needle) == 1
s=s.replace(needle,'c, e := fiAutoLabDial(ctx, &d, o.Kind, o.Destination)')
s=s.replace('import (','import (\n labos "os"\n laberrors "errors"',1)
s+='''
func fiAutoLabDial(ctx context.Context, d *net.Dialer, kind byte, target netip.AddrPort) (net.Conn, error) {
	if kind != protocol.TCP || target.String() != "93.184.216.34:443" {
		return nil, laberrors.New("lab blocks every other outbound relay destination")
	}
	addr, err := netip.ParseAddrPort(labos.Getenv("VELIQ_LAB_ORIGIN"))
	if err != nil || addr.Addr().String() != "127.0.0.1" || addr.Port() == 0 {
		return nil, laberrors.New("lab requires an explicit IPv4 loopback origin")
	}
	return d.DialContext(ctx, "tcp4", addr.String())
}
'''
p=d/'relay_server.go'
p.write_text(s)
(d/'overlay.json').write_text(json.dumps({'Replace':{str(src):str(p)}}))
PY
export VELIQ_LAB_OVERLAY=1
go test -overlay="$d/overlay.json" -tags=veliq_isolated_auto_lab -race ./services/control-plane -run '^TestIsolatedOrdinaryAutoSelectsFIAndForwardsHTTPS$' -count=3 -v
