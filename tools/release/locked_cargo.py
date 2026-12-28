#!/usr/bin/env python3
"""Private PATH adapter: sustc generates its standalone crate just before build-sbf."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib


def dependencies(lock):
    packages = tomllib.loads(lock.read_text())["package"]
    return {(p["name"], p["version"], p["source"], p["checksum"])
            for p in packages if "source" in p}


def main(args):
    cargo = os.environ["REAL_CARGO"]
    if args[0] == "build-sbf" and args[1:] != ["--version"]:
        if "--arch" not in args or args[args.index("--arch") + 1] != "v3":
            sys.exit("expected SBF v3")
        manifest = Path(args[args.index("--manifest-path") + 1])
        lock = manifest.with_name("Cargo.lock")
        root = Path(os.environ["RELEASE_ROOT"])
        # Keep Cargo's own resolver, but only let it prune the workspace lock
        # and add the generated local package, never float a registry version.
        shutil.copyfile(root / "Cargo.lock", lock)
        subprocess.run([cargo, "tree", "--offline", "--depth", "0",
                        "--manifest-path", manifest], check=True)
        if not dependencies(lock) <= dependencies(root / "Cargo.lock"):
            sys.exit("dependency not pinned by workspace Cargo.lock")
        shutil.copyfile(lock, root / "resolved.lock")
        pos = args.index("--") if "--" in args else len(args)
        args[pos:pos] = ["--offline", "--skip-tools-install", "--quiet"]
        if "--" not in args:
            args.append("--")
        args.append("--locked")
    elif args[0] == "build":
        args.append("--frozen")
    os.execv(cargo, [cargo, *args])


if __name__ == "__main__":
    main(sys.argv[1:])
