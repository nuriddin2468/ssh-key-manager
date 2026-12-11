#!/bin/sh
# SSH Key Manager, .deb postinst and .rpm %post: the system user and the
# folder of the device unlock helper (docs/linux-device-unlock.md). Safe to
# run again. A failure here only leaves device unlock unavailable, so it
# never fails the install.
#
# The folder is the user's home: pkexec changes into the home of the user it
# runs a program as, and refuses to run it if it can't.

user=sshkey-manager
dir=/var/lib/ssh-key-manager

# An account of that name this script would have made: in /etc/passwd, a
# system uid, no login shell. Any other (a person's, one from LDAP) is left
# alone, and device unlock stays off.
ours() {
    entry=$(grep "^$user:" /etc/passwd) || return 1
    uid=$(echo "$entry" | cut -d: -f3)
    shell=$(echo "$entry" | cut -d: -f7)
    max=$(awk '$1 == "SYS_UID_MAX" { print $2 }' /etc/login.defs 2>/dev/null)
    [ -n "$max" ] || max=999
    [ "$uid" -gt 0 ] 2>/dev/null && [ "$uid" -le "$max" ] || return 1
    case "$shell" in
    */nologin | /bin/false | /usr/bin/false) return 0 ;;
    *) return 1 ;;
    esac
}

if ! getent passwd "$user" >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    useradd --system --user-group --no-create-home --home-dir "$dir" \
        --shell "$nologin" --comment "SSH Key Manager device unlock" "$user" ||
        echo "ssh-key-manager: could not create the user $user; device unlock stays off" >&2
elif ! ours; then
    echo "ssh-key-manager: the account $user exists and isn't a local system account without a login; device unlock stays off" >&2
    exit 0
elif [ "$(getent passwd "$user" | cut -d: -f6)" != "$dir" ]; then
    usermod --home "$dir" "$user" ||
        echo "ssh-key-manager: could not set the home of $user; device unlock stays off" >&2
fi

if getent passwd "$user" >/dev/null 2>&1; then
    # Kept across upgrades: the secrets inside are what device unlock opens.
    mkdir -p "$dir" &&
        chown "$user:$user" "$dir" &&
        chmod 0700 "$dir" ||
        echo "ssh-key-manager: could not set up $dir; device unlock stays off" >&2
fi

exit 0
