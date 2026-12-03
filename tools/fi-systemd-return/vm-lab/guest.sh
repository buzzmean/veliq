#!/usr/bin/env bash
set -euo pipefail
finish(){ n=$?; echo "VELIQ_VM_GUEST_EXIT=$n"; sleep 1; /usr/bin/systemctl poweroff || true; }
trap finish EXIT
echo "VELIQ_VM_GUEST_BOOT systemd=$(cat /proc/1/comm) model=$(cat /sys/class/dmi/id/product_name)"
test "$(cat /proc/1/comm)" = systemd
test "$(cat /sys/class/dmi/id/product_name)" = VELIQ-FI-ISOLATED-VM
test "$(ls /sys/class/net)" = lo
dir=/opt/veliq-vm
mkdir -p /var/tmp/veliq-pg /var/tmp/veliq-db
tar xzf "$dir/pg.tar.gz" -C /var/tmp/veliq-pg
chmod 0755 "$dir" /var/tmp/veliq-pg; chmod 0700 /var/tmp/veliq-db
chown nobody:nogroup /var/tmp/veliq-db
runuser -u nobody -- "/var/tmp/veliq-pg/bin/initdb" -D /var/tmp/veliq-db --username=veliq_lab --auth=trust --encoding=UTF8 --locale=C > /var/tmp/veliq-pg-init.log
runuser -u nobody -- "/var/tmp/veliq-pg/bin/pg_ctl" -D /var/tmp/veliq-db -l /var/tmp/veliq-db/server.log -o "-h 127.0.0.1 -p 35437 -c unix_socket_directories=''" -w start
export VELIQ_TEST_DATABASE_URL='postgresql://veliq_lab@127.0.0.1:35437/postgres?sslmode=disable'
mkdir -p /opt/veliq-vm/test-tmp
export TMPDIR=/opt/veliq-vm/test-tmp
export VELIQ_SYSTEMD_VM_PAYLOAD="$dir"
"$dir/registry.test" -test.v -test.timeout=150s -test.run='^TestRealSystemdFIReturnVM$'
