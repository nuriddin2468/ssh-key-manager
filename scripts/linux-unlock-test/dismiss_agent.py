#!/usr/bin/env python3
"""A polkit authentication agent for one process that dismisses every
dialog, as a desktop's agent does when the user presses Cancel: it answers
BeginAuthentication with org.freedesktop.PolicyKit1.Error.Cancelled, which
polkitd records as dismissed and pkexec turns into exit 126. pkttyagent
can't do that: ending its input counts as a failed authentication.

    dismiss_agent.py PID

Prints REGISTERED once it is the agent for PID, then DIALOG for each dialog.
Runs as the process's user (driver.py).
"""

import sys

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

AGENT = "org.freedesktop.PolicyKit1.AuthenticationAgent"
PATH = "/dev/sshkeymanager/test/DismissAgent"


class Agent(dbus.service.Object):
    @dbus.service.method(AGENT, in_signature="sssa{ss}sa(sa{sv})", out_signature="")
    def BeginAuthentication(self, action_id, message, icon_name, details, cookie, identities):
        print("DIALOG", flush=True)
        raise dbus.exceptions.DBusException(
            "dismissed by the test agent", name="org.freedesktop.PolicyKit1.Error.Cancelled"
        )

    @dbus.service.method(AGENT, in_signature="s", out_signature="")
    def CancelAuthentication(self, cookie):
        pass


def start_time(pid):
    with open(f"/proc/{pid}/stat") as stat:
        # The fields after the command's closing parenthesis; start time is 22nd.
        return int(stat.read().rsplit(")", 1)[1].split()[19])


def main():
    pid = int(sys.argv[1])
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    Agent(bus, PATH)
    authority = dbus.Interface(
        bus.get_object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority"),
        "org.freedesktop.PolicyKit1.Authority",
    )
    subject = (
        "unix-process",
        {"pid": dbus.UInt32(pid), "start-time": dbus.UInt64(start_time(pid))},
    )
    authority.RegisterAuthenticationAgent(subject, "en_US.UTF-8", PATH)
    print("REGISTERED", flush=True)
    GLib.MainLoop().run()


main()
