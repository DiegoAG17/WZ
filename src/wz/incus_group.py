from __future__ import annotations

import grp
import os
import shlex
import shutil
import sys

_SENTINEL = "_WZ_REGROUPED"


def ensure_incus_admin_group() -> None:
    """If incus-admin exists and this user is a member on paper but this shell's
    session hasn't picked it up (usermod -aG only applies to new logins), transparently
    re-exec wz under `sg incus-admin` instead of making the user run newgrp by hand."""
    if os.environ.get(_SENTINEL):
        return
    try:
        group = grp.getgrnam("incus-admin")
    except KeyError:
        return

    if group.gr_gid in os.getgroups():
        return  # already active in this session

    uid_name = os.environ.get("USER") or os.getlogin()
    if uid_name not in group.gr_mem:
        return  # not a member at all; healthcheck will explain how to fix that

    sg = shutil.which("sg")
    if not sg:
        return

    exe = shutil.which("wz") or sys.argv[0]
    cmd = shlex.join([exe, *sys.argv[1:]])
    print("[wz] refreshing incus-admin group for this shell session...", file=sys.stderr)
    os.environ[_SENTINEL] = "1"
    os.execvp(sg, [sg, "incus-admin", "-c", cmd])
