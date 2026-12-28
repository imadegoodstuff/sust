"""Optional smoke test: python test/install.py [code|cursor] after build.py."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
package = json.loads((root / "package.json").read_text(encoding="utf-8"))
vsix = root / "dist" / f"{package['name']}-{package['version']}.vsix"
cli = shutil.which(sys.argv[1] if len(sys.argv) > 1 else "code")
if not cli or not vsix.is_file():
    sys.exit("Build the VSIX first and specify a VS Code-compatible CLI on PATH.")

with tempfile.TemporaryDirectory(dir=root, prefix=".test-vsix-") as tmp:
    base = Path(tmp)
    env = dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp, APPDATA=tmp, LOCALAPPDATA=tmp)
    env.pop("VSCODE_IPC_HOOK_CLI", None)
    command = [cli, "--user-data-dir", str(base / "profile"),
               "--extensions-dir", str(base / "extensions"), "--disable-telemetry"]
    subprocess.run([*command, "--install-extension", str(vsix)], env=env, check=True)
    listing = subprocess.check_output([*command, "--list-extensions", "--show-versions"],
                                      env=env, text=True)
    expected = f"{package['publisher']}.{package['name']}@{package['version']}"
    if expected not in listing.splitlines():
        sys.exit(f"Expected {expected} in {listing}")
    print(f"Installed {expected} in an isolated profile")
