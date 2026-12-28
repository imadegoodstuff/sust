"""Python test API for the local Sust host. No network or third-party modules."""
import functools
import json
import random
import re
import shutil
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
U64_MAX = (1 << 64) - 1


def build(source, compiler, work):
    """Use one immutable input for both emit and idl, with a fixed file name."""
    shutil.copyfile(source, work / "contract.sust")
    emit = subprocess.check_output([compiler, "emit", "contract.sust"], cwd=work)
    (work / "emitted.rs").write_bytes(emit)
    idl = json.loads(subprocess.check_output([compiler, "idl", "contract.sust"], cwd=work))
    shutil.copyfile(HERE / "mock.rs", work / "mock.rs")
    host = work / "host"
    subprocess.run(["rustc", "--edition=2021", "mock.rs", "-o", host], cwd=work, check=True)
    Vault.host = host
    Vault.idl = idl


def u64(value):
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError(f"expected u64, got {value!r}")
    return value


def alias(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", value):
        raise ValueError(f"invalid account alias: {value!r}")
    return value


def encode(kind, value):
    if kind == "u64":
        return u64(value).to_bytes(8, "little")
    if kind == "bool" and type(value) is bool:
        return bytes([value])
    if kind == "address":
        return (b"" if alias(value) == "-" else value.encode()).ljust(32, b"\0")
    raise ValueError(f"expected {kind}, got {value!r}")


def decode(kind, data):
    if kind == "u64":
        return int.from_bytes(data[:8], "little")
    if kind == "bool":
        return bool(data[0])
    if kind == "address":
        return data[:32].rstrip(b"\0").decode("ascii") or "-"
    raise ValueError(f"unknown state type {kind!r}")


class Vault:
    """A fresh vault per instance. Each call runs a new host with a private snapshot."""

    def __init__(self, *, balance=0, now=0, wallets=None):
        self.balance = u64(balance)
        self.now = u64(now)
        self.wallets = dict(wallets or {})
        self.tokens = {}
        self._token_info = {}
        self._raw = bytes(self.idl["stateLen"])
        self.trace = []

    def token(self, name, amount, *, mint="default", owned=True):
        if name in self.wallets or name in self.tokens or type(owned) is not bool:
            raise ValueError(f"invalid or duplicate token account {name!r}")
        self._token_info[alias(name)] = (alias(mint), owned)
        self.tokens[name] = u64(amount)

    @property
    def state(self):
        return {f["name"]: decode(f["type"], self._raw[f["offset"]:])
                for f in self.idl["state"]}

    def snapshot(self):
        return dict(state=self.state, balance=self.balance,
                    wallets=self.wallets.copy(), tokens=self.tokens.copy())

    def function(self, name):
        for fn in self.idl["functions"]:
            if fn["name"] == name:
                return fn
        raise ValueError(f"unknown function {name!r}")

    def call(self, name, args=None, *, expect="ok"):
        fn = self.function(name)
        args = {} if args is None else args
        names = [p["name"] for p in fn["params"]]
        if not isinstance(args, dict) or set(args) != set(names):
            raise ValueError(f"{name}: expected parameters {names}, got {args!r}")
        payload = b"".join(encode(p["type"], args[p["name"]]) for p in fn["params"])
        rows = [f"{self._raw.hex() or '-'} {u64(self.now)} {u64(self.balance)} "
                f"{fn['selector']} {payload.hex() or '-'}"]
        for key, amount in self.wallets.items():
            rows.append(f"wallet {alias(key)} {u64(amount)}")
        for key, amount in self.tokens.items():
            mint, owned = self._token_info[key]
            rows.append(f"token {alias(key)} {u64(amount)} {mint} {int(owned)}")

        self.trace = [f"call {name} {args} now={self.now}"]
        output = subprocess.check_output([self.host], input="\n".join(rows), text=True)
        status = self._result(output.splitlines())
        if expect is not None and status != expect:
            raise AssertionError(f"expected {expect}, got {status}\n" + "\n".join(self.trace))
        return status

    def _result(self, lines):
        fields = {f["offset"]: f["name"] for f in self.idl["state"]}
        accounts = {"wallet": {}, "token": {}}
        for line in lines[:-1]:
            tag, rest = line.split(" ", 1)
            if tag == "trace":
                self.trace.append(rest)
            elif tag in ("get", "set"):
                offset, value = rest.split()
                self.trace.append(f"{tag} self.{fields[int(offset)]} = {value}")
            elif tag in accounts:
                key, amount = rest.split()
                accounts[tag][key] = int(amount)
            else:
                raise RuntimeError(f"unexpected host event: {line}")

        result, value = lines[-1].split(" ", 1)
        if result == "ok":
            balance, raw = value.split()
            state = bytes.fromhex(raw) if raw != "-" else b""
            if (len(state) != self.idl["stateLen"] or
                    accounts["wallet"].keys() != self.wallets.keys() or
                    accounts["token"].keys() != self.tokens.keys()):
                raise RuntimeError("incomplete host snapshot")
            self.balance, self._raw = int(balance), state
            self.wallets, self.tokens = accounts["wallet"], accounts["token"]
            self.trace.append("commit")
            return "ok"
        if result == "require":
            req = next(r for r in self.idl["requires"] if r["code"] == int(value))
            value = f"require:{req['line']}"
            self.trace.append(f"{value}:{req['col']} in {req['function']} ({req['code']:#x})")
        elif result != "error":
            raise RuntimeError(f"unexpected host result: {lines[-1]}")
        self.trace.append(f"rollback {value}")
        return value


def property_test(method):
    """Give each generated case a separate RNG so replay never needs earlier draws."""
    @functools.wraps(method)
    def run(self):
        for index in property_test.indices:
            seed = property_test.seed
            with self.subTest(replay=f"--seed {seed} --case {index}"):
                method(self, random.Random(f"{seed}:{index}"))
    return run
