#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=$(realpath "${1:-${CARGO_TARGET_DIR:-target}/debug/asteradm}")
test -x "$binary"
for image in debian:12-slim ubuntu:24.04; do
    echo "Testing $image"
    "${CONTAINER_CLI:-docker}" run --rm -i \
        --mount "type=bind,src=$binary,dst=/usr/local/bin/asteradm,ro" \
        "$image" bash -s < "$script_dir/scripts/test-asteradm-systemd.sh"
done
