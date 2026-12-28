// Detached authentication of release.py certificate bytes. No I/O or trust store.
import { ml_dsa65 as ml } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";

export const ML = "ml-dsa-65";
export const SLH = "slh-dsa-sha2-128s";
export const BOTH = `${ML}+${SLH}`;
const algorithms = { ml, slh };
const suites = new Map([[ML, ["ml"]], [SLH, ["slh"]], [BOTH, ["ml", "slh"]]]);
const certificateContext = Buffer.from("sust-release-v1/certificate.json");
const authorizationContext = Buffer.from("sust-release-v1/authorize-upgrade");
const possessionContext = Buffer.from("sust-release-v1/prove-possession");

function fields(value, names) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).length !== names.length ||
      !names.every(name => Object.hasOwn(value, name))) {
    throw new Error(`expected exactly: ${names.join(", ")}`);
  }
}

function members(version, suite) {
  if (!Number.isSafeInteger(version) || version < 1) throw new Error("invalid policy version");
  if (!suites.has(suite)) throw new Error("unknown release suite");
  return suites.get(suite);
}

function decode(hex, length) {
  if (typeof hex !== "string" || hex.length !== 2 * length || /[^0-9a-f]/.test(hex)) {
    throw new Error("invalid hex or length");
  }
  return Buffer.from(hex, "hex");
}

function policy(input) {
  fields(input, ["version", "suite", "publicKeys"]);
  const { version, suite, publicKeys } = input;
  const names = members(version, suite);
  fields(publicKeys, names);
  const keys = {};
  for (const name of names) {
    keys[name] = decode(publicKeys[name], algorithms[name].lengths.publicKey);
    if (!keys[name].some(Boolean)) throw new Error("zero public key");
  }
  // Fixed field and key order, independent of JSON property order.
  const tuple = [version, suite, ...names.map(name => keys[name].toString("hex"))];
  return { version, suite, names, keys, tuple };
}

/** Keep secretKeys (Uint8Arrays) offline. Only policy is public JSON. */
export function generateReleaseKeys(version, suite) {
  const publicKeys = {}, secretKeys = {};
  for (const name of members(version, suite)) {
    const pair = algorithms[name].keygen();
    publicKeys[name] = Buffer.from(pair.publicKey).toString("hex");
    secretKeys[name] = pair.secretKey;
  }
  return { policy: { version, suite, publicKeys }, secretKeys };
}

function sign(p, secretKeys, message, context) {
  fields(secretKeys, p.names);
  const signatures = {};
  for (const name of p.names) {
    const alg = algorithms[name];
    const key = secretKeys[name];
    if (!(key instanceof Uint8Array) || key.length !== alg.lengths.secretKey ||
        !p.keys[name].equals(alg.getPublicKey(key))) {
      throw new Error(`${name} key mismatch`);
    }
    const sig = alg.sign(message, key, { context });
    if (!alg.verify(sig, message, p.keys[name], { context })) throw new Error("signature self-check failed");
    signatures[name] = Buffer.from(sig).toString("hex");
  }
  return { version: p.version, suite: p.suite, signatures };
}

function verify(p, signed, message, context) {
  fields(signed, ["version", "suite", "signatures"]);
  if (signed.version !== p.version || signed.suite !== p.suite) return false;
  const { signatures } = signed;
  fields(signatures, p.names);
  return p.names.every(name => {
    const alg = algorithms[name];
    const sig = decode(signatures[name], alg.lengths.signature);
    return alg.verify(sig, message, p.keys[name], { context });
  });
}

function certificateMessage(p, bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) throw new Error("expected certificate bytes");
  return Buffer.concat([Buffer.from(JSON.stringify(p.tuple) + "\n"), bytes]);
}

export function signCertificate(input, secretKeys, bytes) {
  const p = policy(input);
  return sign(p, secretKeys, certificateMessage(p, bytes), certificateContext);
}

/** The pinned policy is supplied locally, never selected by the envelope. */
export function verifyCertificate(trusted, bytes, signed) {
  try {
    const p = policy(trusted);
    return verify(p, signed, certificateMessage(p, bytes), certificateContext);
  } catch {
    return false;
  }
}

function transition(current, candidate) {
  const from = policy(current), to = policy(candidate);
  if (to.version !== from.version + 1) throw new Error("expected the next policy version");
  const message = Buffer.from(JSON.stringify([from.tuple, to.tuple]));
  return { from, to, message };
}

// Separate signing operations so old and new secrets need not share a machine.
export function authorizeUpgrade(current, candidate, oldSecrets) {
  const { from, message } = transition(current, candidate);
  return sign(from, oldSecrets, message, authorizationContext);
}

export function proveUpgrade(current, candidate, newSecrets) {
  const { to, message } = transition(current, candidate);
  return sign(to, newSecrets, message, possessionContext);
}

/** Does not persist or activate a policy. Pin the exact approved candidate separately. */
export function verifyUpgrade(trusted, candidate, evidence) {
  try {
    const { from, to, message } = transition(trusted, candidate);
    fields(evidence, ["authorization", "proof"]);
    return verify(from, evidence.authorization, message, authorizationContext)
      && verify(to, evidence.proof, message, possessionContext);
  } catch {
    return false;
  }
}
