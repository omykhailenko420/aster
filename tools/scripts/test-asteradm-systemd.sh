#!/bin/bash
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -yqq --no-install-recommends systemd >/dev/null
systemd-creds --version | head -1
systemd-machine-id-setup
test ! -S /run/systemd/io.systemd.Credentials

umask 077
if runuser -u nobody -- asteradm mission init demo --storage systemd --authority /tmp/unprivileged 2>/tmp/error; then
    exit 1
fi
grep -q 'require root' /tmp/error

export XDG_DATA_HOME=/tmp/data
env PATH="" /usr/local/bin/asteradm mission init demo --storage systemd
asteradm mission init demo --storage systemd --init-ledger
ledger=$XDG_DATA_HOME/aster/missions/demo/authority.redb
test "$(stat -c %a "$ledger")" = 600
runuser -u nobody -- test ! -r "$ledger"
cred=$XDG_DATA_HOME/aster/missions/demo/root-secret.cred
test "$(stat -c %a "$cred")" = 600
systemd-creds decrypt "$cred" - >/dev/null
env PATH="" /usr/local/bin/asteradm mission issue demo --storage systemd \
    --node one --grant relay:team:1 --out /tmp/one.bundle

head -c 32 /dev/urandom >/tmp/fixture
systemd-creds encrypt --with-key=host --name=root-secret.cred /tmp/fixture /tmp/fixture.cred
asteradm mission init other --storage systemd --init-ledger --root-secret /tmp/fixture.cred
asteradm mission issue other --storage systemd --root-secret /tmp/fixture.cred \
    --node two --grant relay:team:1 --out /tmp/two.bundle
test -s /tmp/one.bundle
test -s /tmp/two.bundle

pending=$XDG_DATA_HOME/aster/missions/demo/pending
test "$(stat -c %a "$pending")" = 700
test "$(stat -c %a "$pending"/*.cred)" = 600
mv /tmp/one.bundle /tmp/original.bundle
asteradm mission issue demo --storage systemd --node one --grant relay:team:1 --out /tmp/one.bundle
cmp /tmp/original.bundle /tmp/one.bundle
asteradm mission cleanup demo --force
test -z "$(ls -A "$pending")"
test -s /tmp/one.bundle
