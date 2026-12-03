#!/usr/bin/env bash
# Build the isolated guest payload. No system install and no network at runtime.
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: build-seed.sh ABSOLUTE_NEW_SEED_DIR ABSOLUTE_TEST_POSTGRES_BUNDLE' >&2; exit 2; }
src="$(cd "$(dirname "$0")" && pwd)"
out="$1"
pg="$2"
[[ "$out" == /* && "$pg" == /* && ! -e "$out" && -f "$pg" ]]
cd "$src/../../.."
mkdir -p "$out/payload"
cp "$src/"{user-data,meta-data,network-config} "$out/"
cp "$src/guest.sh" "$out/payload/"
export CGO_ENABLED=0
go test ./services/control-plane -c -o "$out/payload/registry.test"
go build -ldflags '-X main.variant=old' -o "$out/payload/relay-old" ./internal/artifactfixture
go build -ldflags '-X main.variant=new' -o "$out/payload/relay-new" ./internal/artifactfixture
go build -o "$out/payload/fi-systemd-return" ./tools/fi-systemd-return
go build -o "$out/payload/witness-tool" ./tools/relay-artifact-proof
cp "$src/../"veliq-fi-return.{service,timer} "$out/payload/"
cp "$pg" "$out/payload/pg.tar.gz"
