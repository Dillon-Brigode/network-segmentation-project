#!/usr/bin/env python3
"""Run Avahi with private runtime/services mounts inside an existing network NS.

Invoked only through `unshare --mount --propagation private`. The bind mounts
die with this process and do not modify the host's Avahi configuration or /run.
"""
import os
from pathlib import Path
import subprocess
import sys


def main():
    private_run, services, *command = sys.argv[1:]
    if not command or not Path("/etc/avahi/services").is_dir():
        raise RuntimeError("Avahi's installed service directory is required")
    if os.readlink("/proc/self/ns/mnt") == os.readlink(f"/proc/{os.getppid()}/ns/mnt"):
        raise RuntimeError("Refusing mounts without a private mount namespace; invoke through unshare")
    subprocess.run(["mount", "--make-rprivate", "/"], check=True, timeout=5)
    for source, target in ((private_run, "/run"), (services, "/etc/avahi/services")):
        subprocess.run(["mount", "--bind", str(Path(source).resolve()), target],
                       check=True, timeout=5)
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
