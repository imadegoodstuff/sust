#!/usr/bin/env python3
"""Create or independently reproduce a Sust release. No signing or deployment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
CHECKER = "scripts/verify-artifact.py"
ADAPTER = "tools/release/locked_cargo.py"
CERT = "certificate.json"
ARTIFACTS = {"idl.json", "solana.json", "lib.rs", "program.so", "Pair.lean", "Cargo.toml",
             "Cargo.lock", "domain.json"}
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(text):
    if 32 <= len(text) <= 44 and all(c in ALPHABET for c in text):
        n = 0
        for c in text:
            n = n * 58 + ALPHABET.index(c)
        if n and len(text) - len(text.lstrip("1")) + (n.bit_length() + 7) // 8 == 32:
            return n.to_bytes(32)
    raise argparse.ArgumentTypeError("expected a nonzero 32-byte base58 value")


def base58(text):
    decode(text)
    return text


def domain(genesis):
    version = 2 if genesis else 1
    return {"version": version, "programId": "", "context": f"sust-v{version}",
            "domain": f"SUST-V{version}/call", **({"genesisHash": genesis} if genesis else {})}


def domain_artifacts(crate, sidecar, manifest, genesis):
    require(json.loads(sidecar) == domain(genesis), "compiler domain mismatch")
    features = tomllib.loads(manifest.decode()).get("features", {})
    pin = crate / "src/genesis.rs"
    result = {"domain.json": sidecar}
    if genesis:
        require(features.get("default") == ["sust-v2"], "missing V2 default feature")
        result["genesis.rs"] = pin.read_bytes()
        require(result["genesis.rs"] == f"{list(decode(genesis))}\n".encode(),
                "compiled genesis pin mismatch")
    else:
        require(not pin.exists() and not features.get("default"), "unexpected V2 configuration")
    return result


def hashes(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def canonical(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def compare(expected, actual, label):
    for name in sorted(expected.keys() | actual.keys()):
        require(name in expected and name in actual and expected[name] == actual[name],
                f"{label} mismatch: {name}")


def snapshot(source):
    paths = [ROOT / name for name in [
        "Cargo.toml", "Cargo.lock", CHECKER, ADAPTER, "tools/release/release.py",
        "proofs/lean-toolchain", "proofs/lakefile.toml", "proofs/lake-manifest.json",
    ]]
    paths.extend((ROOT / "proofs").glob("*.lean"))
    paths.extend((ROOT / "proofs/Sust").rglob("*.lean"))
    for crate in ("runtime", "crates/sust-slh", "sustc", "cli", "difftest"):
        directory = ROOT / crate
        paths.append(directory / "Cargo.toml")
        if (directory / "build.rs").exists():
            paths.append(directory / "build.rs")
        for path in (directory / "src").rglob("*"):
            require(not path.is_symlink(), f"unexpected symlink: {path}")
            if path.is_file():
                paths.append(path)
    files = {"main.sust": source.read_bytes()}
    for path in paths:
        require(path.is_file() and not path.is_symlink() and path.resolve() == path,
                f"missing or linked input: {path}")
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def environment(root):
    cargo = shutil.which("cargo")
    require(cargo, "cargo not found")
    shim = root / "bin/cargo"
    shim.parent.mkdir()
    shutil.copyfile(root / ADAPTER, shim)
    shim.chmod(0o700)
    env = {key: os.environ[key] for key in ("HOME", "CARGO_HOME", "RUSTUP_HOME", "ELAN_HOME")
           if key in os.environ}
    env.update(PATH=f"{shim.parent}:{Path.home()}/.elan/bin:{os.environ['PATH']}",
               REAL_CARGO=cargo, RELEASE_ROOT=str(root), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", SOURCE_DATE_EPOCH="0", TZ="UTC", LC_ALL="C",
               PYTHONDONTWRITEBYTECODE="1",
               RUSTFLAGS=f"--remap-path-prefix={root}=/sust --remap-path-prefix={Path.home()}=/home/builder")
    return env


def build(inputs, genesis, *, include_audit=False):
    with tempfile.TemporaryDirectory(prefix="sust-release-") as tmp:
        root = Path(tmp).resolve()
        for name, data in inputs.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        env = environment(root)

        def run(*cmd, cwd=root):
            try:
                return subprocess.check_output(cmd, cwd=cwd, env=env, text=True).strip()
            except subprocess.CalledProcessError as error:
                print(error.output, file=sys.stderr)
                raise

        pin = inputs["proofs/lean-toolchain"].decode().strip()
        installed = run("elan", "toolchain", "list").splitlines()
        require(any(line.split()[0] == pin for line in installed if line.strip()),
                f"install {pin} first; no downloads during release")
        env["ELAN_TOOLCHAIN"] = pin
        versions = {name: run(name, "--version", cwd=root / "proofs")
                    for name in ("rustc", "cargo", "python3", "lean", "lake")}
        versions["sustc"] = tomllib.loads(inputs["sustc/Cargo.toml"].decode())["package"]["version"]
        versions["cargo-build-sbf"] = run("cargo", "build-sbf", "--version")
        run("cargo", "build", "--bin", "sustc", "-p", "sustc")
        cmd = ["target/debug/sustc", "build", "main.sust", "--verify", "--out", "out"]
        if genesis:
            cmd.extend(["--genesis-hash", genesis])
        run(*cmd)
        out = root / "out"
        crate, = (out / "gen").iterdir()
        idl = out / f"{crate.name}.json"
        rust = crate / "src/lib.rs"
        pair = root / "Pair.lean"
        run("python3", CHECKER, "--idl", idl, "--rust", rust, "--certificate", pair,
            "--", "main.sust")
        lock = (crate / "Cargo.lock").read_bytes()
        require(lock == (root / "resolved.lock").read_bytes(), "backend changed Cargo.lock")
        binary = (out / f"{crate.name}.so").read_bytes()
        require(binary.startswith(b"\x7fELF"), "expected an ELF program")
        # The absolute path in the generated manifest is specific to this build.
        manifest = (crate / "Cargo.toml").read_bytes().replace(
            str(root / "runtime").encode(), b"${ROOT}/runtime")
        artifacts = {
            "idl.json": idl.read_bytes(), "lib.rs": rust.read_bytes(), "program.so": binary,
            "solana.json": (out / f"{crate.name}.solana.json").read_bytes(),
            "Pair.lean": pair.read_bytes(), "Cargo.lock": lock, "Cargo.toml": manifest,
        }
        if include_audit:
            artifacts["audit.json"] = (out / f"{crate.name}.audit.json").read_bytes()
        sidecar = (out / f"{crate.name}.domain.json").read_bytes()
        artifacts.update(domain_artifacts(crate, sidecar, manifest, genesis))
        compare(inputs, {name: (root / name).read_bytes() for name in inputs}, "input drift")
        return artifacts, versions


def reproduce(source, genesis, directory=None, *, include_audit=False):
    inputs = snapshot(source)
    if directory is not None:
        files = read_bundle(directory, genesis)
        cert = json.loads(files.pop(CERT))
        require(isinstance(cert, dict) and cert.get("domain") == domain(genesis) and
                json.loads(files["domain.json"]) == domain(genesis), "domain mismatch")
        require(cert.get("inputs_sha256") == hashes(inputs), "release inputs mismatch")
        require(cert.get("artifacts_sha256") == hashes(files), "release artifacts mismatch")
    print("Clean build 1/2", file=sys.stderr)
    options = {"include_audit": True} if include_audit else {}
    artifacts, tools = build(inputs, genesis, **options)
    print("Clean build 2/2", file=sys.stderr)
    second, versions = build(inputs, genesis, **options)
    compare(artifacts, second, "clean build")
    compare(tools, versions, "toolchain")
    compare(inputs, snapshot(source), "checkout changed during build")
    # Proof Mode uses the report from these exact builds. Keep the distribution
    # bundle format unchanged and never accept a report from a supplied bundle.
    audit = artifacts.pop("audit.json") if include_audit else None
    artifacts[CERT] = canonical({
        "format": "sust-build-v1", "clean_builds": 2, "arch": "v3",
        "domain": domain(genesis),
        "inputs_sha256": hashes(inputs), "artifacts_sha256": hashes(artifacts),
        "tools": tools, "lean": "Sust.Artifact.Certified (extracted IDL/Rust model only)",
    })
    if directory is not None:
        compare(artifacts, read_bundle(directory, genesis), "release")
    if include_audit:
        artifacts["audit.json"] = audit
    return artifacts


def names(genesis):
    return ARTIFACTS | {CERT} | ({"genesis.rs"} if genesis else set())


def read_bundle(directory, genesis):
    require(not directory.is_symlink() and directory.is_dir(), "expected a release directory")
    require({p.name for p in directory.iterdir()} == names(genesis),
            "missing or unexpected release file")
    files = {}
    for name in names(genesis):
        path = directory / name
        require(not path.is_symlink() and path.is_file(), f"not a regular file: {name}")
        files[name] = path.read_bytes()
    return files


def publish(directory, files, genesis):
    require(files.keys() == names(genesis), "unexpected release file")
    directory.mkdir(mode=0o700)
    for name, data in files.items():
        with (directory / name).open("xb") as stream:
            stream.write(data)


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("command", choices=["create", "verify"])
    cli.add_argument("source", type=Path)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--genesis-hash", type=base58, help="require this V2 domain (default: V1)")
    args = cli.parse_args()
    if args.command == "create":
        require(not args.directory.exists(), "output must be a new directory")
        expected = reproduce(args.source, args.genesis_hash)
        publish(args.directory, expected, args.genesis_hash)
        compare(expected, read_bundle(args.directory, args.genesis_hash), "release")
    else:
        expected = reproduce(args.source, args.genesis_hash, args.directory)
    print(f"RELEASE-OK: {args.directory} program.so SHA-256 {hashes(expected)['program.so']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError, argparse.ArgumentTypeError,
            subprocess.CalledProcessError) as exc:
        sys.exit(f"RELEASE-FAILED: {exc}")
