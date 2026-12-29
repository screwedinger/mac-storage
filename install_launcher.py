"""Install a double-clickable macOS Launcher on Desktop (normal user)."""
import argparse
import os
from pathlib import Path
import shlex
import sys

def install(target, repo, allow_trash=False):
    target=Path(target);repo=Path(repo).resolve()
    args=["/usr/bin/python3",str(repo/"app.py")]+(["--allow-trash"] if allow_trash else [])
    body="#!/bin/sh\n# Storage Atlas — generated launcher. Close this Terminal window to stop.\nexec "+shlex.join(args)+"\n"
    # Never replace an unrelated file or symlink.
    fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o700)
    with os.fdopen(fd,"w") as f:f.write(body)
    return target

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--allow-trash",action="store_true")
    args=p.parse_args()
    if sys.platform!="darwin" or os.geteuid()==0:p.error("Run on your Mac as your normal user")
    target=Path.home()/"Desktop"/("Storage Atlas Cleanup.command" if args.allow_trash else "Storage Atlas.command")
    try:install(target,Path(__file__).parent,args.allow_trash)
    except FileExistsError:p.error("Launcher already exists; use it, or install the other mode")
    print("Double-click:",target)
if __name__=="__main__":main()
