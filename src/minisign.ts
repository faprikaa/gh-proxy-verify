import { HttpError } from "./github";
import type { Verdict } from "./verify";

interface Parsed {
  prehashed: boolean;
  signature: Uint8Array;
  globalSignature: Uint8Array;
  trustedComment: string;
  publicKey: Uint8Array;
  keyId: string;
  keyIdMatches: boolean;
}

export const isMinisign = (text: string) => text.startsWith("untrusted comment:");

/** Tauri membungkus file minisign sekali lagi dengan base64. */
export function unwrapBase64(text: string): string {
  const trimmed = text.trim();
  try {
    const decoded = new TextDecoder().decode(decode(trimmed));
    if (isMinisign(decoded)) return decoded.trim();
  } catch {
    // Bukan base64.
  }
  return trimmed;
}

export function parseMinisign(signatureText: string, keyText: string): Parsed {
  const lines = signatureText.split(/\r?\n/);
  const packet = tryDecode(lines[1]);
  const globalSignature = tryDecode(lines[3]);
  const algorithm = packet && String.fromCharCode(packet[0], packet[1]);
  if (
    packet?.length !== 74 ||
    globalSignature?.length !== 64 ||
    !lines[2]?.startsWith("trusted comment: ") ||
    (algorithm !== "ED" && algorithm !== "Ed")
  ) {
    throw new HttpError(422, "File signature minisign rusak atau tidak lengkap.");
  }

  const key = tryDecode(keyText.split(/\r?\n/).filter((line) => line && !isMinisign(line))[0]);
  if (key?.length !== 42 || key[0] !== 0x45 || key[1] !== 0x64) {
    throw new HttpError(422, "Public key minisign tidak valid. Biasanya diawali dengan RW.");
  }
  return {
    prehashed: algorithm === "ED",
    signature: packet.slice(10),
    globalSignature,
    trustedComment: lines[2].slice("trusted comment: ".length),
    publicKey: key.slice(10),
    keyId: keyId(key),
    keyIdMatches: keyId(packet) === keyId(key),
  };
}

export async function verifyMinisign(parsed: Parsed, message: Uint8Array): Promise<Verdict> {
  const signer = { fingerprint: parsed.keyId };
  if (!parsed.keyIdMatches) {
    return { valid: false, reason: "Signature dibuat dengan key lain, bukan public key ini.", signer };
  }
  const key = await crypto.subtle.importKey("raw", parsed.publicKey, "Ed25519", false, ["verify"]);
  if (!(await crypto.subtle.verify("Ed25519", key, parsed.signature, message))) {
    return { valid: false, reason: "Signature tidak cocok dengan isi file.", signer };
  }
  const comment = new TextEncoder().encode(parsed.trustedComment);
  const signed = new Uint8Array(parsed.signature.length + comment.length);
  signed.set(parsed.signature);
  signed.set(comment, parsed.signature.length);
  if (!(await crypto.subtle.verify("Ed25519", key, parsed.globalSignature, signed))) {
    return { valid: false, reason: "Trusted comment sudah diubah.", signer };
  }
  return { valid: true, signer, trustedComment: parsed.trustedComment };
}

/** Key ID disimpan little-endian, tetapi minisign menampilkannya terbalik. */
const keyId = (packet: Uint8Array) =>
  Array.from(packet.slice(2, 10).reverse(), (byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();

function decode(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

function tryDecode(line: string | undefined): Uint8Array | null {
  try {
    return line ? decode(line.trim()) : null;
  } catch {
    return null;
  }
}
