#!/usr/bin/env python3
"""Record or independently replay a Restricted V1 release on a disposable validator."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import release

SOURCE = release.ROOT / "examples/restricted.sust"
# Changing the contract requires reviewing the independent model below.
SOURCE_SHA256 = "88c9eee61ba22af9a99dc63fb6e2310455656414f7995a0f7b03dfd7e7a68a54"
WORKER = release.ROOT / "js/verify-certified.js"
CALLS = [
    {"fn": "pay", "target": "recipient", "amount": 1},
    {"fn": "configure", "target": "recipient"},
    {"fn": "configure", "target": "other"},
    {"fn": "pay", "target": "recipient", "amount": 1_000_000},
    {"fn": "pay", "target": "recipient", "amount": 1_000_001},
    {"fn": "pay", "target": "other", "amount": 1},
    {"fn": "pay", "target": "recipient", "amount": 0},
    {"fn": "pay", "target": "recipient", "amount": 1},
]


def reference(program_hash):
    """Source-level transitions, independent of generated IDL, SDK and runtime."""
    state = {"nonce": 0, "configured": False, "recipient": None,
             "balances": {"treasury": 10_000_000, "recipient": 1_000_000, "other": 1_000_000}}
    result = {"program_sha256": program_hash, "initial": state, "steps": []}
    for call in CALLS:
        target = call["target"]
        error = None
        if call["fn"] == "configure":
            if state["configured"]:
                error = 0x5400
            else:
                state = {**state, "configured": True, "recipient": target}
        elif not state["configured"]:
            error = 0x5401
        elif target != state["recipient"]:
            error = 0x5402
        elif not 0 < call["amount"] <= 1_000_000:
            error = 0x5403
        else:
            balances = state["balances"].copy()
            balances["treasury"] -= call["amount"]
            balances[target] += call["amount"]
            state = {**state, "balances": balances}
        if error is None:
            state = {**state, "nonce": state["nonce"] + 1}
        result["steps"].append({"call": call, "error": error, "after": state})
    return result


def compare(expected, actual, field):
    """JSON equality with exact types (in Python True == 1) and a first differing path."""
    release.require(type(expected) is type(actual), f"type mismatch: {field}")
    if isinstance(expected, dict):
        release.require(expected.keys() == actual.keys(), f"fields mismatch: {field}")
        for key in expected:
            compare(expected[key], actual[key], f"{field}.{key}")
    elif isinstance(expected, list):
        release.require(len(expected) == len(actual), f"length mismatch: {field}")
        for i, value in enumerate(expected):
            compare(value, actual[i], f"{field}[{i}]")
    else:
        release.require(expected == actual, f"mismatch: {field}: expected {expected!r}, got {actual!r}")


def execute(so, idl, program_hash):
    observed = json.loads(subprocess.check_output(
        ["node", WORKER, so, idl, program_hash], input=release.canonical(CALLS)))
    compare(reference(program_hash), observed, "execution")
    return observed


def evidence(bundle):
    files = release.reproduce(SOURCE, None, bundle)
    cert = json.loads(files[release.CERT])
    compare(release.domain(None), cert["domain"], "domain")
    compare(SOURCE_SHA256, cert["inputs_sha256"]["main.sust"], "restricted source")
    hashes = release.hashes(files)
    program_hash = cert["artifacts_sha256"]["program.so"]
    compare(program_hash, hashes["program.so"], "program.so")
    # Never reopen the caller's paths for execution after verification.
    with tempfile.TemporaryDirectory(prefix="sust-reproduced-") as tmp:
        staged = Path(tmp) / "bundle"
        release.publish(staged, files, None)
        observed = execute(staged / "program.so", staged / "idl.json", program_hash)
    return {"format": "sust-restricted-trace-v1", "domain": cert["domain"],
            "source_sha256": SOURCE_SHA256, "certificate_sha256": hashes.pop(release.CERT),
            "artifacts_sha256": hashes, "execution": observed}


def run(action, bundle, trace):
    release.require(trace.resolve().parent != bundle.resolve(), "keep evidence outside the bundle")
    if action == "record":
        release.require(not trace.exists(), "expected a new trace path")
        data = evidence(bundle)
        with trace.open("xb") as out:
            out.write(release.canonical(data))
    else:
        raw = trace.read_bytes()
        recorded = json.loads(raw)
        release.require(raw == release.canonical(recorded), "expected canonical trace JSON")
        data = evidence(bundle)
        compare(data, recorded, "trace")
    return data["execution"]["program_sha256"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=["record", "replay"])
    parser.add_argument("bundle", type=Path)
    parser.add_argument("trace", type=Path)
    args = parser.parse_args()
    digest = run(args.action, args.bundle, args.trace)
    print(f"TRACE-OK: {args.action} {args.trace} program.so SHA-256 {digest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError) as exc:
        sys.exit(f"TRACE-FAILED: {exc}")
