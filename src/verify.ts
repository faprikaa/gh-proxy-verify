import { fetchGitHub, HttpError, type Target } from "./github";
import { digestStream, toHex, type Digest, type HashJob } from "./digest";
import { ChecksumError, parseChecksum } from "../public/checksum.js";
import { isMinisign, parseMinisign, unwrapBase64, verifyMinisign } from "./minisign";
import { isPgp, parsePgpSignatures, pgpHashJob, readPgpKeys, verifyPgp } from "./pgp";

export interface Verdict {
  valid: boolean;
  /** Alasan kalau tidak valid. */
  reason?: string;
  signer?: { fingerprint: string; userIDs?: string[] };
  signedAt?: string;
  trustedComment?: string;
  expectedHash?: string;
  warnings?: string[];
}

export interface VerifyResult extends Verdict {
  method: "checksum" | "pgp" | "minisign";
  algorithm: string;
  file: string;
  size: number;
  sha256: string;
}

interface Input {
  target: Target;
  signature: Uint8Array;
  key: Uint8Array;
  maxBytes: number;
}

// Minisign mode lama menandatangani isi file langsung, jadi seluruh file harus masuk memori.
const MAX_LEGACY_MINISIGN = 32 * 1024 * 1024;

export async function verify({ target, signature, key, maxBytes }: Input): Promise<VerifyResult> {
  // Hash pertama selalu SHA-256 dari isi file, untuk dicocokkan lagi di laptop.
  const read = async (jobs: HashJob[], keep = false) => {
    const response = await fetchGitHub(target.url, { headers: { "user-agent": "gh-proxy-verify" } });
    const limit = keep ? Math.min(maxBytes, MAX_LEGACY_MINISIGN) : maxBytes;
    return digestStream(response, [{ algorithm: "SHA-256" }, ...jobs], limit, keep);
  };
  const base = (digest: Digest) => ({
    file: target.filename,
    size: digest.size,
    sha256: toHex(digest.hashes[0]),
  });

  if (isPgp(signature)) {
    requireKey(key, "PGP");
    const keys = await readPgpKeys(key);
    const signatures = await parsePgpSignatures(signature);
    const jobs = signatures.map(pgpHashJob);
    const digest = await read(jobs);
    const verdict = await verifyPgp(signatures, digest.hashes.slice(1), keys);
    return { method: "pgp", algorithm: jobs[0].algorithm, ...base(digest), ...verdict };
  }

  const text = unwrapBase64(new TextDecoder().decode(signature));
  if (isMinisign(text)) {
    requireKey(key, "minisign");
    const parsed = parseMinisign(text, unwrapBase64(new TextDecoder().decode(key)));
    const digest = await read(parsed.prehashed ? [{ algorithm: "BLAKE2b-512" }] : [], !parsed.prehashed);
    const verdict = await verifyMinisign(parsed, parsed.prehashed ? digest.hashes[1] : digest.content!);
    return {
      method: "minisign",
      algorithm: parsed.prehashed ? "Ed25519 + BLAKE2b-512" : "Ed25519",
      ...base(digest),
      ...verdict,
    };
  }

  const expected = readChecksum(text, target.filename);
  const digest = await read([{ algorithm: expected.algorithm }]);
  const actual = toHex(digest.hashes[1]);
  const valid = actual === expected.hash;
  return {
    method: "checksum",
    algorithm: expected.algorithm,
    ...base(digest),
    valid,
    expectedHash: expected.hash,
    ...(valid ? {} : { reason: `Hash file berbeda. Hasil hitungan server: ${actual}` }),
  };
}

function readChecksum(text: string, filename: string) {
  try {
    return parseChecksum(text, filename);
  } catch (error) {
    if (error instanceof ChecksumError) throw new HttpError(422, error.message);
    throw error;
  }
}

function requireKey(key: Uint8Array, kind: string) {
  if (!key.length) throw new HttpError(400, `Signature ${kind} butuh public key pembuatnya.`);
}
