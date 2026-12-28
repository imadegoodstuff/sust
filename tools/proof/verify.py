#!/usr/bin/env python3
"""Rebuild Sust V2 and emit fresh evidence, never a transaction or a safety score."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
import deployment
import release


def digest(data):
    return hashlib.sha256(data).hexdigest()


def evidence(files, program, genesis, url):
    audit = json.loads(files["audit.json"])
    manifest = json.loads(files[release.CERT])
    idl = json.loads(files["idl.json"])
    release.require(audit["schema"] == 1 and manifest["domain"] == release.domain(genesis),
                    "unexpected audit or domain")
    deployment_check = {"status": "not_checked"}
    if url:
        slot, authority = deployment.observe(files["program.so"], url, program, genesis)
        deployment_check = {
            "status": "matched", "commitment": "finalized", "lastDeploySlot": str(slot),
            "upgradeAuthority": authority, "immutable": authority is None,
        }
    # A function may consult state which another entry point can change.
    # Include all such writers, even if there is no transfer in that entry point.
    functions = audit["functions"]
    writers = {field["name"]: [] for field in idl["state"]}
    for fn in functions:
        for field in fn["effects"]["stateWrites"]:
            writers[field].append(fn["name"])
    release.require([f["name"] for f in functions] == [f["name"] for f in idl["functions"]],
                    "inconsistent dispatch list")
    return {
        "schema": "sust-evidence-v1", "programId": program, "genesisHash": genesis,
        "sourceSha256": manifest["inputs_sha256"]["main.sust"],
        "artifactSha256": release.hashes({k: files[k] for k in (
            "program.so", "Pair.lean", "audit.json", "idl.json", release.CERT)}),
        "cleanBuilds": manifest["clean_builds"], "deployment": deployment_check,
        "lean": {"status": "checked", "scope": manifest["lean"]},
        "invariants": audit.get("invariants", []), "warningCount": audit["warningCount"],
        "usesTokens": idl["tokens"], "stateWriters": writers,
        "functions": [{"name": fn["name"], "effects": fn["effects"],
                       "selector": entry["selector"], "params": entry["params"]}
                      for fn, entry in zip(functions, idl["functions"])],
        "notEstablished": ["source_to_elf_equivalence", "absence_of_business_admins",
                           "live_vault_configuration", "unconditional_exit", "transaction_safety"],
    }


def verify(source, program, genesis, url=None, bundle=None):
    release.require(0 < len(source) <= 65536, "expected 1..65536 source bytes")
    # Never build a caller-provided project, or load a verifier from a supplied bundle.
    with tempfile.TemporaryDirectory(prefix="sust-proof-") as tmp:
        path = Path(tmp) / "main.sust"
        path.write_bytes(source)
        files = release.reproduce(path, genesis, bundle, include_audit=True)
    result = evidence(files, program, genesis, url)
    release.require(result["sourceSha256"] == digest(source), "source changed")
    return {"evidence": result, "evidenceSha256": digest(release.canonical(result))}


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("source", help=".sust file, or - for stdin")
    cli.add_argument("--program-id", required=True, type=release.base58)
    cli.add_argument("--genesis-hash", required=True, type=release.base58)
    cli.add_argument("--bundle", type=Path, help="optional independently supplied V2 release")
    network = cli.add_mutually_exclusive_group(required=True)
    network.add_argument("--url", help="trusted Solana RPC for finalized read-only inspection")
    network.add_argument("--offline", action="store_true", help="skip deployment, never grant admission")
    args = cli.parse_args()
    if args.source == "-":
        source = sys.stdin.buffer.read(65537)
    else:
        with Path(args.source).open("rb") as stream:
            source = stream.read(65537)
    print(json.dumps(verify(source, args.program_id, args.genesis_hash, args.url, args.bundle),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RecursionError, subprocess.SubprocessError,
            argparse.ArgumentTypeError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        print(json.dumps({"error": "verification_failed", "decision": "DENY"}))
        sys.exit(1)
