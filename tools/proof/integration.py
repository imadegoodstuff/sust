"""Slow local-only test: deploy a temporary immutable V2 program and ask the stdio agent."""
import json
from pathlib import Path
import subprocess
import tempfile
import time

from verify import digest, release

ROOT = release.ROOT
URL = "http://127.0.0.1:19447"
SOURCE = ROOT / "tools/proof/examples/permit.sust"


def run(tmp, validator):
    def new_key(name):
        path = tmp / f"{name}.json"
        subprocess.run(["solana-keygen", "new", "--silent", "--no-bip39-passphrase",
                        "--outfile", path], check=True, stdout=subprocess.DEVNULL)
        return path

    payer, program = new_key("payer"), new_key("program")

    def sol(*args):
        if validator.poll() is not None:
            raise RuntimeError("local validator stopped")
        return subprocess.check_output(["solana", "--url", URL, "--keypair", payer, *args],
                                       stderr=subprocess.PIPE if args == ("genesis-hash",) else None,
                                       text=True, timeout=100).strip()

    for attempt in range(60):
        try:
            genesis = release.base58(sol("genesis-hash"))
            break
        except subprocess.CalledProcessError:
            if attempt == 59:
                raise
            time.sleep(.25)
    program_id = subprocess.check_output(
        ["solana-keygen", "pubkey", program], text=True).strip()
    sol("airdrop", "5")
    outputs, _ = release.build(release.snapshot(SOURCE), genesis)
    binary = tmp / "program.so"
    binary.write_bytes(outputs["program.so"])
    sol("program", "deploy", binary, "--program-id", program, "--final")
    print("Loopback deploy:", program_id, digest(outputs["program.so"]), flush=True)
    policy = {
        "programId": program_id, "genesisHash": genesis, "rpc": URL,
        "sourceSha256": digest(SOURCE.read_bytes()), "function": "redeem", "maxLamports": "1000000",
        "require": [{"id": "one_use", "kind": "single_use"}, {"id": "cap", "kind": "sol_per_call"},
                    {"id": "only_payee", "kind": "recipient"}, {"id": "funded", "kind": "conserve_sol"}],
        "writers": [{"field": "payee", "function": "configure"}, {"field": "used", "function": "redeem"}],
    }
    file = tmp / "policy.json"
    file.write_text(json.dumps(policy))
    subprocess.run(["node", "js/proof-smoke.js", file, SOURCE, digest(outputs["program.so"])],
                   cwd=ROOT, check=True, timeout=1000)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sust-proof-local-") as directory:
        root = Path(directory)
        with subprocess.Popen(["solana-test-validator", "--ledger", root / "ledger", "--quiet",
                               "--bind-address", "127.0.0.1", "--rpc-port", "19447",
                               "--faucet-port", "19449", "--gossip-port", "19450",
                               "--dynamic-port-range", "19451-19490"], stdout=subprocess.DEVNULL) as node:
            try:
                run(root, node)
            finally:
                node.terminate()
