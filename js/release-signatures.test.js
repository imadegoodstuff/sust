// node --test js/release-signatures.test.js — ephemeral keys; no files or network.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import {
  ML, SLH, BOTH, generateReleaseKeys, signCertificate, verifyCertificate,
  authorizeUpgrade, proveUpgrade, verifyUpgrade,
} from "./release-signatures.js";

const cert = Buffer.from('{\n  "domain": {"version": 1},\n  "format": "sust-build-v1"\n}\n');
const clone = value => JSON.parse(JSON.stringify(value));
const flip = hex => (hex[0] === "0" ? "1" : "0") + hex.slice(1);
const { policy: both, secretKeys: secrets } = generateReleaseKeys(2, BOTH);
const { policy: old, secretKeys: oldSecrets } = generateReleaseKeys(1, ML);
after(() => {
  for (const key of [...Object.values(secrets), ...Object.values(oldSecrets)]) key.fill(0);
});

// Reuse the same keys across suites to test suite binding independently of key changes.
const single = (suite, name) => ({ version: 2, suite, publicKeys: { [name]: both.publicKeys[name] } });
const onlyML = single(ML, "ml"), onlySLH = single(SLH, "slh");
const dual = signCertificate(both, secrets, cert);

test("single suites and AND round-trip and interoperate with noble's pure APIs", () => {
  for (const p of [onlyML, onlySLH, both]) {
    const names = Object.keys(p.publicKeys);
    const keys = Object.fromEntries(names.map(name => [name, secrets[name]]));
    const signed = p === both ? dual : signCertificate(p, keys, cert);
    assert.equal(verifyCertificate(clone(p), Uint8Array.from(cert), clone(signed)), true);
    assert.deepEqual(Object.keys(signed.signatures), names);
    assert.deepEqual(Object.keys(signed), ["version", "suite", "signatures"]);
    const header = JSON.stringify([2, p.suite, ...Object.values(p.publicKeys)]) + "\n";
    const message = Buffer.concat([Buffer.from(header), cert]);
    for (const name of names) {
      const alg = { ml, slh }[name];
      const sig = Buffer.from(signed.signatures[name], "hex");
      const pk = Buffer.from(p.publicKeys[name], "hex");
      assert.equal(alg.verify(sig, message, pk, { context: Buffer.from("sust-release-v1/certificate.json") }), true);
      assert.equal(alg.verify(sig, message, pk, { context: Buffer.from("sust-v2") }), false);
    }
    if (p !== both) {
      assert.equal(verifyCertificate(both, cert, signed), false);
      const name = names[0];
      const stripped = { ...signed, signatures: { [name]: dual.signatures[name] } };
      assert.equal(verifyCertificate(p, cert, stripped), false);
      const spliced = { ...dual, signatures: { ...dual.signatures, ...signed.signatures } };
      assert.equal(verifyCertificate(both, cert, spliced), false);
    }
  }
});

test("certificate bytes, policy version and public keys are pinned", () => {
  for (const changed of [
    cert.subarray(0, -1), Buffer.concat([cert, Buffer.of(0)]),
    Buffer.from(cert.toString().replace("1", "2")), Buffer.from(JSON.stringify(JSON.parse(cert))),
    "", cert.toString(), Buffer.alloc(0), null,
  ]) assert.equal(verifyCertificate(both, changed, dual), false);
  const v3 = { ...both, version: 3 };
  assert.equal(verifyCertificate(v3, cert, { ...dual, version: 3 }), false);
  const substituted = { ...both, publicKeys: { ...both.publicKeys, ml: old.publicKeys.ml } };
  assert.equal(verifyCertificate(substituted, cert, dual), false);
  assert.equal(verifyCertificate(both, cert, { ...dual, publicKeys: both.publicKeys }), false);
  const reversed = { ...both, publicKeys: { slh: both.publicKeys.slh, ml: both.publicKeys.ml } };
  assert.equal(verifyCertificate(reversed, cert, dual), true);
});

test("reject missing, damaged, extra or malformed signature fields, never fall back", () => {
  for (const name of ["ml", "slh"]) {
    const signed = clone(dual);
    delete signed.signatures[name];
    assert.equal(verifyCertificate(both, cert, signed), false);
    const sig = dual.signatures[name];
    for (const bad of [flip(sig), sig.slice(2), sig + "00", sig.toUpperCase(), "zz" + sig.slice(2), null]) {
      signed.signatures[name] = bad;
      assert.equal(verifyCertificate(both, cert, signed), false);
    }
  }
  for (const bad of [
    null, {}, { ...dual, version: 1 }, { ...dual, suite: SLH },
    { ...dual, signatures: { ...dual.signatures, other: "00" } },
  ]) assert.equal(verifyCertificate(both, cert, bad), false);
});

test("reject unknown suites, invalid versions, malformed pins and mismatched signing keys", () => {
  for (const suite of ["auto", "constructor", "__proto__", "ml-dsa-65|slh-dsa-sha2-128s", null]) {
    assert.throws(() => generateReleaseKeys(1, suite), /suite/);
    assert.equal(verifyCertificate({ ...both, suite }, cert, { ...dual, suite }), false);
  }
  for (const version of [0, -1, 1.5, 2 ** 53, "2", NaN]) {
    assert.throws(() => generateReleaseKeys(version, ML), /version/);
    assert.equal(verifyCertificate({ ...both, version }, cert, dual), false);
  }
  for (const bad of [
    { ...both, extra: true }, { ...both, publicKeys: onlyML.publicKeys },
    { ...both, publicKeys: { ...both.publicKeys, slh: "00".repeat(32) } },
    { ...both, publicKeys: { ...both.publicKeys, ml: both.publicKeys.ml + "ff" } },
  ]) assert.throws(() => signCertificate(bad, secrets, cert));
  assert.throws(() => signCertificate(onlyML, oldSecrets, cert), /mismatch/);
  assert.throws(() => signCertificate(both, oldSecrets, cert));
  assert.throws(() => signCertificate(both, secrets, cert.toString()), /bytes/);
});

test("explicit ML to AND upgrade needs old authorization AND possession of both new keys", () => {
  const authorization = authorizeUpgrade(old, both, oldSecrets);
  const proof = proveUpgrade(old, both, secrets);
  const evidence = { authorization, proof };
  assert.equal(verifyUpgrade(old, clone(both), clone(evidence)), true);
  assert.equal(verifyCertificate(old, cert, dual), false);
  assert.equal(verifyCertificate(both, cert, dual), true);
  for (const invalid of [{ authorization }, { proof }, { authorization, proof: dual }, { ...evidence, policy: both }]) {
    assert.equal(verifyUpgrade(old, both, invalid), false);
  }
  for (const part of ["authorization", "proof"]) {
    for (const name of Object.keys(evidence[part].signatures)) {
      const changed = clone(evidence);
      changed[part].signatures[name] = flip(changed[part].signatures[name]);
      assert.equal(verifyUpgrade(old, both, changed), false);
    }
  }
  const alternate = { ...both, publicKeys: { ...both.publicKeys, ml: old.publicKeys.ml } };
  assert.equal(verifyUpgrade(old, alternate, evidence), false);
  assert.equal(verifyUpgrade(old, onlyML, evidence), false);
  assert.equal(verifyUpgrade(both, both, evidence), false);
  for (const version of [1, 2, 4]) {
    const invalid = { ...both, version };
    assert.throws(() => authorizeUpgrade(both, invalid, secrets), /next/);
    assert.throws(() => proveUpgrade(both, invalid, secrets), /next/);
    assert.equal(verifyUpgrade(both, invalid, evidence), false);
  }
});

test("AND applies to outgoing authorization too; the two upgrade roles cannot be replayed", () => {
  const next = { ...old, version: 3 };
  const evidence = {
    authorization: authorizeUpgrade(both, next, secrets),
    proof: proveUpgrade(both, next, oldSecrets),
  };
  assert.equal(verifyUpgrade(both, next, evidence), true);
  delete evidence.authorization.signatures.slh;
  assert.equal(verifyUpgrade(both, next, evidence), false);

  // Even when keys are unchanged, relabeling authorization cannot prove possession.
  const renewed = { ...old, version: 2 };
  const authorization = authorizeUpgrade(old, renewed, oldSecrets);
  const proof = proveUpgrade(old, renewed, oldSecrets);
  assert.equal(verifyUpgrade(old, renewed, { authorization, proof }), true);
  assert.equal(verifyUpgrade(old, renewed, { authorization, proof: { ...authorization, version: 2 } }), false);
  const other = authorizeUpgrade(old, onlyML, oldSecrets);
  assert.equal(verifyUpgrade(old, onlyML, { authorization: other, proof }), false);
});
