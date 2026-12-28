import * as openpgp from "openpgp";
import type { HashJob, HashName } from "./digest";
import { HttpError } from "./github";
import type { Verdict } from "./verify";

// Bagian SignaturePacket yang dipakai di sini tetapi tidak ada di deklarasi tipe openpgp.
type Signature = openpgp.SignaturePacket & {
  hashed: Uint8Array;
  salt: Uint8Array | null;
  toHash(type: openpgp.enums.signature, data: unknown): Uint8Array;
};

const HASHES = new Map<number | null, HashName>([
  [openpgp.enums.hash.sha256, "SHA-256"],
  [openpgp.enums.hash.sha384, "SHA-384"],
  [openpgp.enums.hash.sha512, "SHA-512"],
]);

const EMPTY = { text: null, getBytes: () => new Uint8Array() };
const ARMOR = "-----BEGIN PGP ";

export function isPgp(bytes: Uint8Array): boolean {
  // Paket OpenPGP biner selalu punya bit teratas menyala, jadi tidak pernah berupa teks ASCII.
  return bytes[0] >= 0x80 || head(bytes).includes(ARMOR);
}

export async function parsePgpSignatures(bytes: Uint8Array): Promise<Signature[]> {
  const armored = bytes[0] < 0x80;
  if (armored && head(bytes).includes(`${ARMOR}SIGNED MESSAGE`)) {
    throw new HttpError(422, "Ini pesan clearsigned, bukan detached signature. Pakai file .asc atau .sig-nya.");
  }
  let packets: Signature[];
  try {
    const parsed = armored
      ? await openpgp.readSignature({ armoredSignature: new TextDecoder().decode(bytes) })
      : await openpgp.readSignature({ binarySignature: bytes });
    packets = [...parsed.packets] as Signature[];
  } catch {
    throw new HttpError(422, "Signature PGP rusak atau tidak bisa dibaca.");
  }
  const usable = packets.filter(
    (packet) =>
      (packet.version === 4 || packet.version === 6) &&
      packet.signatureType === openpgp.enums.signature.binary &&
      HASHES.has(packet.hashAlgorithm),
  );
  if (!usable.length) {
    throw new HttpError(422, "Jenis signature PGP ini tidak didukung (misalnya memakai SHA-1 atau mode teks).");
  }
  return usable;
}

/** Hash PGP = salt + isi file + metadata signature. Metadatanya sudah diketahui sejak awal. */
export function pgpHashJob(signature: Signature): HashJob {
  const prefix = signature.salt ?? new Uint8Array();
  return {
    algorithm: HASHES.get(signature.hashAlgorithm)!,
    prefix,
    suffix: signature.toHash(openpgp.enums.signature.binary, EMPTY).slice(prefix.length),
  };
}

/** Valid kalau minimal satu signature cocok dengan salah satu key yang diberikan. */
export async function verifyPgp(signatures: Signature[], hashes: Uint8Array[], keys: openpgp.Key[]): Promise<Verdict> {
  let failure: Verdict | undefined;
  for (const [i, signature] of signatures.entries()) {
    const key = keys.find((candidate) => candidate.getKeys(signature.issuerKeyID).length > 0);
    if (!key) continue;
    signature.hashed = hashes[i];
    const verdict = await verifyOne(signature, key);
    if (verdict.valid) return verdict;
    failure ??= verdict;
  }
  return (
    failure ?? {
      valid: false,
      reason: `Signature dibuat oleh key ${signatures[0].issuerKeyID.toHex().toUpperCase()}, yang tidak ada di public key ini.`,
    }
  );
}

async function verifyOne(signature: Signature, key: openpgp.Key): Promise<Verdict> {
  const info = {
    signer: { fingerprint: key.getFingerprint().toUpperCase(), userIDs: key.getUserIDs() },
    signedAt: signature.created?.toISOString(),
  };
  if (await key.isRevoked()) return { valid: false, reason: "Public key ini sudah dicabut pemiliknya.", ...info };

  let signingKey: openpgp.Key | openpgp.Subkey;
  try {
    // Key harus berlaku pada saat file ditandatangani, sama seperti aturan gpg.
    signingKey = await key.getSigningKey(signature.issuerKeyID, signature.created);
  } catch {
    return { valid: false, reason: "Key ini tidak berlaku untuk tanda tangan pada tanggal itu.", ...info };
  }
  try {
    await signature.verify(signingKey.keyPacket, openpgp.enums.signature.binary, EMPTY, new Date(), true);
  } catch (error) {
    const expired = error instanceof Error && error.message === "Signature is expired";
    return {
      valid: false,
      reason: expired ? "Signature sudah kedaluwarsa." : "Signature tidak cocok dengan isi file.",
      ...info,
    };
  }
  const usableNow = await key.getSigningKey(signature.issuerKeyID).then(
    () => true,
    () => false,
  );
  return {
    valid: true,
    ...info,
    ...(usableNow ? {} : { warnings: ["Key ini sudah tidak berlaku sekarang, tetapi masih berlaku saat file ditandatangani."] }),
  };
}

export async function readPgpKeys(bytes: Uint8Array): Promise<openpgp.Key[]> {
  try {
    if (bytes[0] >= 0x80) return await openpgp.readKeys({ binaryKeys: bytes });
    const blocks = new TextDecoder()
      .decode(bytes)
      .match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----/g);
    const keys = await Promise.all((blocks ?? []).map((armoredKeys) => openpgp.readKeys({ armoredKeys })));
    if (keys.flat().length) return keys.flat();
  } catch {
    // Pesan yang sama untuk key rusak dan key kosong.
  }
  throw new HttpError(422, "Public key PGP kosong atau tidak bisa dibaca.");
}

const head = (bytes: Uint8Array) => new TextDecoder().decode(bytes.subarray(0, 4096));
