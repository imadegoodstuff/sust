#!/usr/bin/env python3
"""Reproduce a release, then inspect a finalized Solana deployment (read-only)."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from release import base58, reproduce, require

LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"


def observe(binary, url, program, cluster):
    def solana(*args):
        cmd = ["solana", "--url", url, "--commitment", "finalized", *args]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
        require(result.returncode == 0, "Solana CLI read failed; check URL, program and CLI")
        return result.stdout

    def show():
        data = json.loads(solana("program", "show", program, "--output", "json"))
        require(isinstance(data, dict) and data.get("programId") == program and
                data.get("owner") == LOADER, "not the expected upgradeable-loader program")
        require("authority" in data, "missing upgrade authority field")
        actual = data["authority"]
        if actual in (None, "none", "None"):
            actual = None
        else:
            require(isinstance(actual, str), "unknown upgrade authority")
            base58(actual)
        require(type(data.get("lastDeploySlot")) is int and data["lastDeploySlot"] >= 0,
                "missing deployment slot")
        require(type(data.get("dataLen")) is int and data["dataLen"] >= len(binary),
                "invalid deployed program length")
        return data["lastDeploySlot"], data["dataLen"], actual

    require(solana("genesis-hash").decode().strip() == cluster, "wrong cluster genesis")
    before = show()
    with tempfile.TemporaryDirectory() as tmp:
        dumped = Path(tmp) / "chain.so"
        solana("program", "dump", program, str(dumped))
        data = dumped.read_bytes()
    require(len(data) == before[1] and data.startswith(binary) and not any(data[len(binary):]),
            "deployed bytes differ from program.so")
    require(show() == before, "program changed during inspection")
    return before[0], before[2]


def inspect(binary, url, program, cluster, authority):
    slot, actual = observe(binary, url, program, cluster)
    if authority is None:
        require(actual is None, "program still upgradeable or unknown authority")
    else:
        require(actual == authority, "wrong upgrade authority")
    return slot


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("source", type=Path)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--program-id", required=True, type=base58)
    cli.add_argument("--url", required=True, help="explicit Solana RPC URL or cluster moniker")
    network = cli.add_mutually_exclusive_group(required=True)
    network.add_argument("--genesis-hash", type=base58, help="V2 release and expected cluster")
    network.add_argument("--v1-cluster", type=base58, help="V1 release; expected cluster only")
    policy = cli.add_mutually_exclusive_group(required=True)
    policy.add_argument("--expect-authority", type=base58, help="pre-finalization public address")
    policy.add_argument("--immutable", action="store_true", help="require no upgrade authority")
    args = cli.parse_args()
    binary = reproduce(args.source, args.genesis_hash, args.directory)["program.so"]
    cluster = args.genesis_hash or args.v1_cluster
    slot = inspect(binary, args.url, args.program_id, cluster, args.expect_authority)
    print(f"DEPLOYMENT-OK: genesis={cluster} program={args.program_id} slot={slot} "
          f"authority={args.expect_authority or 'none'} sha256={hashlib.sha256(binary).hexdigest()}")
    if args.expect_authority:
        print("Still upgradeable. Stop for separate human approval; no transaction was sent.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError, argparse.ArgumentTypeError) as exc:
        sys.exit(f"DEPLOYMENT-FAILED: {exc}")
    except subprocess.SubprocessError:
        sys.exit("DEPLOYMENT-FAILED: build or Solana CLI command failed")
