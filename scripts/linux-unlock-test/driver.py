#!/usr/bin/env python3
"""Linux device unlock scenarios, in the test container (inside.sh).

Each scenario runs the example `linux_unlock` as a test user, in a session
bus of its own with GNOME Keyring unlocked, and pkttyagent as the polkit
authentication agent for that process, answering on a pty as the scenario
says. Containers have no logind session, so a polkit rule gives the test
users `auth_self` (or, for one scenario, `yes`).
"""

import os
import pty
import re
import select
import signal
import subprocess
import sys
import time

ACTION = "dev.sshkeymanager.desktop.unlock-vault"
PASSWORDS = {"tester": "Tester-pass-1", "tester2": "Tester2-pass-1"}
STATE = "/var/lib/ssh-key-manager"
JS_RULE = "/etc/polkit-1/rules.d/50-sshkm-test.rules"
PKLA_RULE = "/etc/polkit-1/localauthority/50-local.d/50-sshkm-test.pkla"
DISMISS_AGENT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dismiss_agent.py")
failures = []


def polkit_has_js_rules():
    version = subprocess.run(["pkaction", "--version"], capture_output=True, text=True).stdout
    number = re.search(r"([\d.]+)\s*$", version.strip()).group(1)
    major, _, minor = number.partition(".")
    return int(major) > 0 or int(minor or 0) >= 106


JS = polkit_has_js_rules()


HELPER = "/usr/libexec/ssh-key-manager/unlock-helper"
# What pkexec gives polkit about the helper; a rule may test any of them, but
# only a trusted caller (root, the action's owner) may pass them, so the app's
# own check can't.
DETAILS = (
    f'action.lookup("user") == "sshkey-manager" && action.lookup("program") == "{HELPER}"'
    f' && action.lookup("command_line") == "{HELPER} v1"'
)


def set_rule(result):
    """Gives the test users `result` (auth_self, yes, or yes-by-details: yes
    only when polkit is told the details pkexec gives) for the action, or
    removes the rule (None): then the defaults apply, which refuse a process
    outside an active session."""
    for path in (JS_RULE, PKLA_RULE):
        if os.path.exists(path):
            os.remove(path)
    if result is not None:
        if JS:
            js, condition = {
                "auth_self": ("AUTH_SELF", "true"),
                "yes": ("YES", "true"),
                "yes-by-details": ("YES", DETAILS),
            }[result]
            text = (
                "polkit.addRule(function (action, subject) {\n"
                f'  if (action.id == "{ACTION}" && /^tester2?$/.test(subject.user)\n'
                f"      && {condition})\n"
                f"    return polkit.Result.{js};\n"
                "  if (action.id == \"%s\" && /^tester2?$/.test(subject.user))\n"
                "    return polkit.Result.AUTH_SELF;\n"
                "});\n"
            ) % ACTION
            path = JS_RULE
        else:
            text = (
                "[sshkm test]\n"
                "Identity=unix-user:tester;unix-user:tester2\n"
                f"Action={ACTION}\n"
                f"ResultAny={result}\nResultInactive={result}\nResultActive={result}\n"
            )
            path = PKLA_RULE
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as rule:
            rule.write(text)
        os.chmod(path, 0o644)
    # polkitd watches these folders.
    time.sleep(2)


def as_user(user, argv):
    return [
        "setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", "--reset-env", "--",
    ] + argv


def with_keyring(user, argv):
    """argv in a session bus of its own, with the user's login keyring
    unlocked (made on first use). A runtime folder of its own too: in a
    shared one, a keyring daemon left from the run before (its bus gone)
    could take this run's unlock, and the new one would start locked."""
    script = (
        'export XDG_RUNTIME_DIR="$(mktemp -d)"; '
        'printf %s "$1" | gnome-keyring-daemon --unlock --components=secrets >/dev/null; '
        'shift; exec "$@"'
    )
    return as_user(user, ["dbus-run-session", "--", "sh", "-c", script, "sh", PASSWORDS[user]] + argv)


def run(user, args, answer=None, keyring=True):
    """Runs `linux_unlock args` as `user`. For the operations that wait for
    a go, starts pkttyagent for the process first, unless `answer` is None,
    and answers its password prompts with `answer`: "right", "wrong",
    "kill" (the agent goes away mid-dialog), or "dismiss": then the agent is
    dismiss_agent.py, which answers as a desktop's Cancel button does.
    Returns (the RESULT line, how many dialogs the agent saw)."""
    argv = ["linux_unlock"] + args
    argv = with_keyring(user, argv) if keyring else as_user(user, argv)
    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        start_new_session=True,
    )
    agent_pid, master, seen, dismisser = None, None, "", None
    if args[0] in ("create", "sign", "concurrent"):
        ready = proc.stdout.readline()
        match = re.match(r"READY (\d+)", ready)
        if not match:
            proc.kill()
            return f"no READY line: {ready!r} {proc.stderr.read()!r}", 0
        if answer == "dismiss":
            dismisser = subprocess.Popen(
                as_user(user, ["python3", DISMISS_AGENT, match.group(1)]),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            registered = dismisser.stdout.readline()
            if registered.strip() != "REGISTERED":
                dismisser.kill()
                proc.kill()
                return f"the test agent didn't register: {registered!r}", 0
        elif answer is not None:
            agent_pid, master = pty.fork()
            if agent_pid == 0:
                os.execvp("setpriv", as_user(user, ["pkttyagent", "--process", match.group(1)]))
            time.sleep(1.5)
        proc.stdin.write("go\n")
        proc.stdin.flush()
    answered = 0
    deadline = time.time() + 60
    while proc.poll() is None and time.time() < deadline:
        if master is None:
            time.sleep(0.1)
            continue
        ready, _, _ = select.select([master], [], [], 0.2)
        if not ready:
            continue
        try:
            chunk = os.read(master, 4096).decode(errors="replace")
        except OSError:
            master = None
            continue
        seen += chunk
        if seen.count("Password:") > answered:
            answered += 1
            # pkttyagent turns echo off after the prompt, flushing what was
            # typed before.
            time.sleep(0.5)
            if answer == "right":
                os.write(master, (PASSWORDS[user] + "\n").encode())
            elif answer == "wrong":
                os.write(master, b"not-the-password\n")
            elif answer == "kill":
                os.kill(agent_pid, signal.SIGKILL)
                master = None
    timed_out = proc.poll() is None
    if timed_out:
        os.killpg(proc.pid, signal.SIGKILL)
    # What the session left (its bus, the keyring, a pkexec still waiting).
    subprocess.run(["pkill", "-KILL", "-U", user], check=False)
    try:
        out, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        out, err = "", "the program's output never closed"
    if agent_pid:
        try:
            os.kill(agent_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(agent_pid, 0)
    result = next((line[7:] for line in out.splitlines() if line.startswith("RESULT ")), None)
    if result is None:
        result = f"no RESULT: stdout={out!r} stderr={err!r}"
    if dismisser:
        dismisser.kill()
        seen = dismisser.communicate()[0]
        return result, seen.count("DIALOG")
    if timed_out:
        result = f"timed out: {result}; the agent showed {seen!r}"
    return result, seen.count("AUTHENTICATING FOR")


def check(name, condition, detail=""):
    print(("PASS " if condition else "FAIL ") + name + ("" if condition else f": {detail}"))
    if not condition:
        failures.append(name)


def mac(result):
    match = re.search(r"mac=(\w+)", result)
    return match and match.group(1)


def half(result):
    match = re.search(r"half=(\w+)", result)
    return match and match.group(1)


# --- the folder the install script made
stat = os.stat(STATE)
import pwd  # noqa: E402

helper_user = pwd.getpwnam("sshkey-manager")
check("the install script made the system user and a private folder",
      stat.st_uid == helper_user.pw_uid and stat.st_mode & 0o777 == 0o700,
      f"uid={stat.st_uid} mode={oct(stat.st_mode)}")
check("the helper's user has no login shell", helper_user.pw_shell.endswith("nologin"),
      helper_user.pw_shell)
check("its home is the folder, which pkexec changes into", helper_user.pw_dir == STATE,
      helper_user.pw_dir)

# --- the action as shipped: the password every time, and only when active
verbose = subprocess.run(["pkaction", "--verbose", "--action-id", ACTION],
                         capture_output=True, text=True).stdout
implicit = dict(re.findall(r"implicit (\w+):\s*(\S+)", verbose))
check("the shipped action asks for the user's own password, every time",
      implicit == {"any": "no", "inactive": "no", "active": "auth_self"}, verbose)

# --- no rule: the defaults refuse a process outside an active session
set_rule(None)
result, _ = run("tester", ["availability"])
check("outside an active session it is unavailable",
      result.startswith("Unavailable(") and "active local session" in result, result)

set_rule("auth_self")
result, _ = run("tester", ["availability"])
check("with auth_self, the system password is offered", result == "Available(SystemPassword)", result)

result, _ = run("tester", ["availability"], keyring=False)
check("without a keyring it says so", result.startswith("Blocked(NeedsKeyring"), result)

# --- turning on, unlocking
created, dialogs = run("tester", ["create", "vault-1", "challenge-1"], answer="right")
check("create asks once and answers", created.startswith("ok mac=") and dialogs == 1,
      f"{created} dialogs={dialogs}")
secret = os.path.join(STATE, str(pwd.getpwnam("tester").pw_uid))
check("the helper kept the user's secret as its own user, 0600",
      os.path.exists(secret) and os.stat(secret).st_uid == helper_user.pw_uid
      and os.stat(secret).st_mode & 0o777 == 0o600)

signed, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="right")
check("sign gives the same key as create", signed == created and dialogs == 1,
      f"{signed} vs {created}, dialogs={dialogs}")

other, _ = run("tester", ["sign", "vault-1", "challenge-2"], answer="right")
check("another challenge gives another MAC", other.startswith("ok") and mac(other) != mac(created)
      and half(other) == half(created), other)

recreated, _ = run("tester", ["create", "vault-1", "challenge-1"], answer="right")
check("turning on again makes a new half, the same MAC",
      recreated.startswith("ok") and mac(recreated) == mac(created) and half(recreated) != half(created),
      recreated)

theirs, _ = run("tester2", ["create", "vault-1", "challenge-1"], answer="right")
check("another user gets another MAC", theirs.startswith("ok") and mac(theirs) != mac(created), theirs)

# --- failures
result, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="wrong")
check("a wrong password fails", result.startswith("err failed") and dialogs >= 1, result)

result, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="dismiss")
check("a dismissed dialog is cancelled", result.startswith("err cancelled") and dialogs == 1,
      f"{result} dialogs={dialogs}")

result, _ = run("tester", ["sign", "vault-1", "challenge-1"], answer="kill")
check("an agent that goes away mid-dialog fails", result.startswith("err failed"), result)

result, _ = run("tester", ["sign", "vault-1", "challenge-1"], answer=None)
check("no agent is unavailable, with the reason",
      result.startswith("err unavailable") and "authentication agent" in result, result)

# --- one dialog at a time
result, dialogs = run("tester", ["concurrent", "vault-1", "challenge-1"], answer="right")
parts = result.split(" | ")
check("two unlocks at once show one dialog and get the same key",
      len(parts) == 2 and parts[0] == parts[1] == recreated and dialogs == 1,
      f"{result} dialogs={dialogs}")

# --- a rule that says yes without a password, added after turning on
def passwordless(rule, label):
    set_rule(rule)
    result, _ = run("tester", ["availability"])
    check(f"{label} blocks it", result.startswith("Blocked(PasswordlessRule"), result)
    result, _ = run("tester", ["sign", "vault-1", "challenge-1"], answer="right")
    check(f"{label}: unlocking deletes the half and says it's gone",
          result.startswith("err not_found") and "without a password" in result
          and "was deleted" in result, result)
    set_rule("auth_self")
    result, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="right")
    check(f"{label}: with the rule gone, the half stays gone",
          result.startswith("err not_found") and "is gone" in result and dialogs == 0,
          f"{result} dialogs={dialogs}")
    result, _ = run("tester", ["create", "vault-1", "challenge-1"], answer="right")
    check(f"{label}: turning on again works", result.startswith("ok"), result)


passwordless("yes", "a passwordless rule")


def details_only():
    """A rule that says yes only on pkexec's details isn't seen by the check
    before pkexec: polkit refuses details from a caller that isn't trusted.
    Pinned, so a change in polkit (or a way around it) shows here."""
    label = "known limit: a passwordless rule on pkexec's details alone"
    set_rule("yes-by-details")
    result, _ = run("tester", ["availability"])
    check(f"{label} isn't seen by the check", result.startswith("Available"), result)
    result, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="right")
    check(f"{label}: pkexec runs the helper without a dialog",
          result.startswith("ok") and dialogs == 0, f"{result} dialogs={dialogs}")
    set_rule("auth_self")


if JS:
    details_only()
else:
    print("SKIP known limit, a passwordless rule on pkexec's details: .pkla rules can't test details")

# --- turning off
result, _ = run("tester", ["delete", "vault-1"])
check("delete removes the half", result == "ok deleted", result)
result, dialogs = run("tester", ["sign", "vault-1", "challenge-1"], answer="right")
check("then sign says not found, without a dialog",
      result.startswith("err not_found") and dialogs == 0, f"{result} dialogs={dialogs}")

# --- the helper refuses what isn't pkexec's
direct = subprocess.run(
    as_user("tester", ["/usr/libexec/ssh-key-manager/unlock-helper", "v1"]),
    input=b"c", capture_output=True,
)
check("run directly, the helper refuses", direct.returncode == 77, direct)
forged = subprocess.run(
    as_user("tester", ["env", "PKEXEC_UID=1", "/usr/libexec/ssh-key-manager/unlock-helper", "v1"]),
    input=b"c", capture_output=True,
)
check("a forged PKEXEC_UID can't reach the folder", forged.returncode == 78, forged)

# --- the helper went missing: blocked, reinstall the package
os.rename("/usr/libexec/ssh-key-manager/unlock-helper", "/tmp/unlock-helper")
result, _ = run("tester", ["availability"])
check("without the helper it says to reinstall", result.startswith("Blocked(Incomplete"), result)
os.rename("/tmp/unlock-helper", "/usr/libexec/ssh-key-manager/unlock-helper")

print()
if failures:
    print(f"{len(failures)} failed: " + ", ".join(failures))
    sys.exit(1)
print("all passed")
