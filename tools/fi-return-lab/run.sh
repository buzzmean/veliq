#!/usr/bin/env bash
# The cloud sandbox denies netlink interface enumeration. In this test build
# only, assert the single loopback address in lieu of netlink; keep all real
# /proc executable, start time, socket-inode and signed bytes checks intact.
set -euo pipefail
cd "$(dirname "$0")/../.."
d="$(mktemp -d)"
trap 'rm -rf -- "$d"' EXIT
python3 - "$d" <<'PY'
import json,pathlib,sys
d=pathlib.Path(sys.argv[1])
src=pathlib.Path("core/relayartifact/artifact.go").resolve()
s=src.read_text()
a=s.index("\taddrs, e := net.InterfaceAddrs()",s.index("func ownedAddress("))
b=s.index("\n}",a)
s=s[:a]+ '\treturn a, a.Addr() == netip.MustParseAddr("127.0.0.1")'+s[b:]
s=s.replace('\n\t"net"','',1)
p=d/'artifact.go'
p.write_text(s)
(d/'overlay.json').write_text(json.dumps({'Replace':{str(src):str(p)}}))
PY
export VELIQ_RETURN_LAB_OVERLAY=1
if [[ "${1:-}" == "--registry" || "${1:-}" == "--joined" ]]; then
  [[ "${VELIQ_TEST_DATABASE_URL:-}" == 'postgresql://veliq_lab@127.0.0.1:35437/postgres?sslmode=disable' ]]
  # The fixture builds an independent witness CLI; it needs the same
  # loopback-only build overlay when running in the restricted cloud.
  test_pattern='^TestFleetArtifactAPIRealRelayUpdateAndRestore$'
  repeats=1
  if [[ "$1" == "--joined" ]]; then
    test_pattern='^TestFIWatchdogOwnsRegistryReturnAfterOperatorDeath$'
    repeats=2
  fi
  GOFLAGS="-overlay=$d/overlay.json" go test -v -count="$repeats" -timeout 80s ./services/control-plane -run "$test_pattern"
else
  [[ $# == 0 ]]
  go test -overlay="$d/overlay.json" -race -v -count=2 -timeout 80s ./tools/fi-return-lab -run '^TestAutonomousReturnFI$'
fi
