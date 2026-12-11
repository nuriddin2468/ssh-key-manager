#!/bin/sh
# Linux device unlock in containers: polkitd, pkexec, the helper as its own
# system user, the polkit policy, the install script, GNOME Keyring for the
# second half, and pkttyagent as the authentication agent.
#
#   scripts/linux-unlock-test/run.sh [ubuntu:24.04|ubuntu:22.04|fedora:41 ...]
#
# Needs Docker. Builds in the container from this checkout (mounted
# read-only); the build cache lives in a Docker volume per image.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ $# -gt 0 ] || set -- ubuntu:24.04 ubuntu:22.04 fedora:41

status=0
for base in "$@"; do
    tag="sshkm-unlock-test:$(echo "$base" | tr ':/' '--')"
    volume="sshkm-unlock-test-target-$(echo "$base" | tr ':/.' '---')"
    echo "=== $base"
    docker build -q --build-arg BASE="$base" -t "$tag" "$here" >/dev/null
    if docker run --rm \
        -v "$root":/src:ro \
        -v "$volume":/target \
        -v sshkm-unlock-test-registry:/root/.cargo/registry \
        "$tag" sh /src/scripts/linux-unlock-test/inside.sh; then
        echo "=== $base: passed"
    else
        echo "=== $base: FAILED"
        status=1
    fi
done
exit $status
