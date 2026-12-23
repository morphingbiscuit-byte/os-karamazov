"""Give up root for the jobs of the web UI that work on files of the service user.

configd starts these jobs as root. The findings database, the marks, the models and the quarantine belong
to the service user, so the jobs that open them run as that user too.
"""

from __future__ import annotations

import os

SERVICE_USER = "_karamazov"


def drop_root(user: str = SERVICE_USER) -> bool:
    """Become the service user for good. False when there is nothing to give up or no such user.

    Any failure is raised, so that a job never goes on with root's rights.
    """
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False
    import pwd  # noqa: PLC0415

    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        return False  # not installed as a package: no service has run here
    if entry.pw_uid == 0:
        raise PermissionError(f"{user} must not be root")
    os.initgroups(user, entry.pw_gid)
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    if 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid()):
        raise PermissionError("root was not given up")
    os.umask(0o077)
    return True
