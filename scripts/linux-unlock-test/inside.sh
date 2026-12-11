#!/bin/sh
# Inside the test container, as root: build, install as the .deb would,
# start the system bus and polkitd, then run the scenarios (driver.py).
set -eu

export CARGO_TARGET_DIR=/target
cd /src

echo "--- build"
cargo build --locked -q --release -p sshkm-unlock-helper
cargo build --locked -q -p sshkm-os --example linux_unlock
# The crates' tests on this distribution, the helper program's included; a
# failure stops the run.
if ! cargo test --locked -q -p sshkm-unlock-helper -p sshkm-os --lib --bins >/tmp/unit.log 2>&1; then
    cat /tmp/unit.log
    echo "FAIL the crates' tests"
    exit 1
fi
grep -E "^test result" /tmp/unit.log

echo "--- the install script leaves an account it didn't make alone"
useradd -m -u 1500 -s /bin/bash sshkey-manager
sh src-tauri/linux/postinst.sh configure 2>/tmp/postinst.err
if [ "$(getent passwd sshkey-manager | cut -d: -f6,7)" = /home/sshkey-manager:/bin/bash ] &&
    [ ! -e /var/lib/ssh-key-manager ] && grep -q "device unlock stays off" /tmp/postinst.err; then
    echo "PASS a person's account named sshkey-manager is left alone"
else
    cat /tmp/postinst.err
    echo "FAIL the install script took over a person's account"
    exit 1
fi
userdel -r sshkey-manager 2>/dev/null

echo "--- install"
install -D -m 0755 /target/release/sshkm-unlock-helper /usr/libexec/ssh-key-manager/unlock-helper
install -D -m 0644 src-tauri/linux/dev.sshkeymanager.desktop.policy \
    /usr/share/polkit-1/actions/dev.sshkeymanager.desktop.policy
xmllint --noout src-tauri/linux/dev.sshkeymanager.desktop.policy
sh src-tauri/linux/postinst.sh configure
# Again, as an upgrade from a build whose user had no home.
usermod --home /nonexistent sshkey-manager
sh src-tauri/linux/postinst.sh configure
install -m 0755 /target/debug/examples/linux_unlock /usr/local/bin/linux_unlock
for user in tester tester2; do
    useradd -m "$user"
done
echo 'tester:Tester-pass-1' | chpasswd
echo 'tester2:Tester2-pass-1' | chpasswd

echo "--- system bus and polkitd"
mkdir -p /run/dbus
dbus-uuidgen --ensure
dbus-daemon --system --fork
for polkitd in /usr/lib/polkit-1/polkitd /usr/libexec/polkitd /usr/lib/policykit-1/polkitd; do
    [ -x "$polkitd" ] && break
done
"$polkitd" --no-debug >/tmp/polkitd.log 2>&1 &
for _ in $(seq 50); do
    dbus-send --system --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames 2>/dev/null |
        grep -q org.freedesktop.PolicyKit1 && break
    sleep 0.2
done
pkaction --version

python3 -u /src/scripts/linux-unlock-test/driver.py
