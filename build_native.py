#!/usr/bin/env python3
"""Explicit local build: no network, package installation, or sudo."""
import os
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from native_scan import LIBRARY, NativeBackend


def build():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise RuntimeError("Build as your normal user, not with sudo.")
    if sys.platform not in ("darwin", "linux"):
        raise RuntimeError("Native reader supports macOS and Linux test hosts.")
    if sys.platform == "darwin":
        # Avoid invoking the compiler stub and triggering an installation prompt.
        if subprocess.run(["/usr/bin/xcode-select", "-p"], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            raise RuntimeError("No selected developer tools; keep using the Python scanner. Nothing was installed.")
        compiler = "/usr/bin/clang"
        flags = ["-dynamiclib"]
    else:
        compiler = shutil.which("cc")
        flags = ["-shared", "-fPIC"]
    if not compiler or not os.path.isfile(compiler):
        raise RuntimeError("No existing C compiler; keep using the Python scanner.")
    source = Path(__file__).resolve().with_name("native_scan.c")
    # Reuse a verified binary when the source and ABI are unchanged.
    try:
        NativeBackend()
        print("Native reader is already current.")
        return
    except (OSError, AttributeError):
        pass
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix=".build-native-", dir=source.parent) as directory:
        temp = Path(directory) / LIBRARY.name
        subprocess.run([compiler, "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", '-DSA_SOURCE_SHA="' + digest + '"',
                        *flags, str(source), "-o", str(temp)], check=True)
        NativeBackend(temp)  # ABI self-test before replacing output.
        os.replace(temp, LIBRARY)
    print("Built", LIBRARY.name, "— use audit.py --engine native")


if __name__ == "__main__":
    try:
        build()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print("Native build failed:", exc, file=sys.stderr)
        sys.exit(1)
