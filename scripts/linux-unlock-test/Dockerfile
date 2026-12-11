# A system with polkitd, pkexec, a system D-Bus and GNOME Keyring, for the
# Linux device unlock tests (run.sh). BASE picks the distribution. Python's
# D-Bus binding runs the test agent that dismisses dialogs (dismiss_agent.py).
ARG BASE=ubuntu:24.04
FROM ${BASE}
ARG BASE

RUN set -eux; \
    if command -v apt-get >/dev/null; then \
      export DEBIAN_FRONTEND=noninteractive; \
      apt-get update; \
      if apt-cache show pkexec >/dev/null 2>&1; then polkit="polkitd pkexec"; else polkit="policykit-1"; fi; \
      apt-get install -y --no-install-recommends $polkit dbus dbus-daemon gnome-keyring \
        python3 python3-dbus python3-gi ca-certificates curl gcc libc6-dev util-linux passwd \
        libxml2-utils procps; \
      rm -rf /var/lib/apt/lists/*; \
    else \
      dnf install -y polkit dbus-daemon dbus-tools gnome-keyring python3 python3-dbus \
        python3-gobject-base ca-certificates curl gcc util-linux shadow-utils libxml2 procps-ng; \
      dnf clean all; \
    fi

RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH=/root/.cargo/bin:$PATH
