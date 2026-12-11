#!/bin/sh
# SSH Key Manager, .deb postrm: on purge, the device unlock helper's secrets
# go. Device unlock then turns itself off if the app is installed again. The
# system user stays: files elsewhere may still carry its uid.

if [ "$1" = "purge" ]; then
    rm -rf /var/lib/ssh-key-manager
fi

exit 0
