"""Recognize a closed sustc artifact family; emit and check a raw sBPF body."""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
SUSTC = HERE.parents[1] / "target/release/sustc"
LEAN = ["lean", "+leanprover/lean4:v4.24.0", "-DwarningAsError=true"]
REQUIRE = 0x5400


@dataclass(frozen=True)
class Body:
    size: int
    offset: int


def expect(condition, what):
    if not condition:
        raise ValueError(f"unsupported artifact: {what}")


def unique_object(pairs):
    obj = dict(pairs)
    expect(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def same(actual, expected, what):
    # In Python, True == 1 == 1.0. These are different compiler outputs.
    expect(json.dumps(actual, sort_keys=True, allow_nan=False)
           == json.dumps(expected, sort_keys=True, allow_nan=False), what)


def recognize(raw, source):
    """Only called on the result of a fresh strict compile, never an IDL alone."""
    expect(re.fullmatch(r"[A-Za-z0-9_./-]+\.sust", source), "source name")
    artifact = json.loads(raw, object_pairs_hook=unique_object)
    expect(type(artifact) is dict and set(artifact) == {"idl", "solanaIdl", "report", "rust"},
           "compile envelope")
    idl = artifact["idl"]
    fields = idl["state"]
    expect(type(fields) is list and 1 <= len(fields) <= 16, "state size")
    names = [field["name"] for field in fields]
    expect(all(type(n) is str and re.fullmatch(r"[a-z][a-z0-9_]*", n) for n in names)
           and len(set(names)) == len(names) and "used" in names, "state names")
    body = Body(len(names), names.index("used"))
    site = idl["requires"][0]
    expect(all(type(site[k]) is int and site[k] > 0 for k in ("line", "col")), "source location")
    same(idl, {
        "name": "Ticket", "crate": "ticket", "stateLen": body.size, "tokens": False,
        "state": [{"name": n, "type": "bool", "offset": i} for i, n in enumerate(names)],
        "functions": [{"name": "consume", "selector": 0, "params": []}],
        "requires": [{"code": REQUIRE, "function": "consume",
                      "line": site["line"], "col": site["col"]}],
    }, "Sust IDL")

    # Anchor the entire emitted program, including dispatch, not just a body substring.
    rust = (HERE / "consume.rs.in").read_text(encoding="utf-8")
    rust = rust.replace("@SOURCE@", source).replace("@SIZE@", str(body.size))
    expect(artifact["rust"] == rust.replace("@OFFSET@", str(body.offset)), "generated Rust")

    report = artifact["report"]
    same([report["schema"], report["diagnostics"], report["warningCount"]], [1, [], 0], "report")
    fn, = report["functions"]
    expect(fn["name"] == "consume", "reported function")
    same(fn["effects"], {
        "stateReads": ["used"], "stateWrites": ["used"],
        "authorization": ["verifiedCall", "authoritySigner", "currentNonce", "hybridSignerIfConfigured"],
        "accountConstraints": [], "requireCodes": [0], "readsClock": False,
        "readsBalance": False, "readsTokenBalance": False, "transfers": [],
        "solUpperBoundLamports": "0", "solBudgetLamports": None, "solBudgetStatus": "notDeclared",
    }, "effects")
    sol = artifact["solanaIdl"]
    same([sol["address"], sol["metadata"]["name"]], ["", "ticket"], "Solana metadata")
    state, = [t["type"] for t in sol["types"] if t["name"] == "VaultState"]
    call, = [t["type"] for t in sol["types"] if t["name"] == "GuardedCall"]
    same(state, {"kind": "struct", "fields": [{"name": n, "type": "bool"} for n in names]},
         "Solana state")
    same(call, {"kind": "enum", "variants": [{"name": "consume"}]}, "Solana call")
    return body


def compile_source(path):
    source = str(path.resolve())
    result = subprocess.run([SUSTC, "compile", source, "--strict"], check=True, stdout=subprocess.PIPE)
    return recognize(result.stdout, source)


def assemble(body):
    # r1 already points to the state slice; offsets are relative to it.
    word = struct.Struct("<BBhi").pack
    return b"".join((
        word(0xb7, 0x00, 0, REQUIRE),      # mov64 r0, 0x5400
        word(0x71, 0x12, body.offset, 0),  # ldxb r2, [r1 + offset]
        word(0x55, 0x02, 2, 0),           # jne r2, 0, exit
        word(0x72, 0x01, body.offset, 1),  # stb [r1 + offset], 1
        word(0xb7, 0x00, 0, 0),           # mov64 r0, 0
        word(0x95, 0x00, 0, 0),           # exit
    ))


def core(body, index_type):
    # Only bounded integer literals cross the artifact -> Lean boundary.
    return f"""namespace Examples.SustConsume

@[inline] def fresh (b : UInt8) : Bool := b == 0
@[inline] def used : {index_type} := {body.offset}
@[inline] def stateLen : {index_type} := {body.size}
"""


def generate(body, out):
    binary = out / "consume.bin"
    binary.write_bytes(assemble(body))
    model = (HERE / "Model.lean.in").read_text(encoding="utf-8")
    literal = str(list(binary.read_bytes()))
    (out / "Model.lean").write_text(
        core(body, "Nat") + model.replace("@BYTES@", literal), encoding="utf-8")
    adapter = (HERE / "Adapter.lean.in").read_text(encoding="utf-8")
    (out / "SustConsume.lean").write_text(
        "import LeanSVM\nopen LeanSVM\n\n" + core(body, "UInt64") + adapter, encoding="utf-8")


def build(source, out, check):
    body = compile_source(source)
    with TemporaryDirectory(dir=HERE) as temp:
        staged = Path(temp)
        generate(body, staged)
        subprocess.run([*LEAN, "Model.lean"], cwd=staged, check=True)
        if check:
            for file in staged.iterdir():
                if file.read_bytes() != (out / file.name).read_bytes():
                    raise ValueError(f"generated bytes differ: {file.name}")
        else:
            out.mkdir()  # Never reuse stale files or overwrite previous results.
            for file in staged.iterdir():
                file.rename(out / file.name)
    print(f"checked local model: size={body.size} used={body.offset}; LeanSVM adapter NOT certified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="new directory, or existing with --check")
    parser.add_argument("--check", action="store_true", help="rebuild and compare all three files")
    args = parser.parse_args()
    try:
        build(args.source, args.out, args.check)
    except (ValueError, OSError, TypeError, KeyError, IndexError, subprocess.CalledProcessError) as e:
        sys.exit(f"lean-backend: {e}")
