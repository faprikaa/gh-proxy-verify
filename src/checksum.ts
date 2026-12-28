import type { HashName } from "./digest";
import { HttpError } from "./github";

const BY_LENGTH: Record<number, HashName> = { 64: "SHA-256", 96: "SHA-384", 128: "SHA-512" };

/** Terima hash polos, "sha256:<hash>", atau isi file checksum (format GNU dan BSD). */
export function parseChecksum(text: string, filename: string): { algorithm: HashName; hash: string } {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 1) {
    const bare = /^(?:sha-?(?:256|384|512)[:=])?([0-9a-f]+)$/i.exec(lines[0]);
    if (bare) return withAlgorithm(bare[1]);
  }

  let entries = 0;
  for (const line of lines) {
    const gnu = /^([0-9a-f]{64,128})\s+\*?(.+)$/i.exec(line);
    const bsd = /^SHA-?(?:256|384|512) ?\((.+)\) ?= ?([0-9a-f]+)$/i.exec(line);
    const entry = gnu ? { hash: gnu[1], name: gnu[2] } : bsd ? { hash: bsd[2], name: bsd[1] } : null;
    if (!entry) continue;
    entries++;
    if (entry.name.split(/[\\/]/).pop() === filename) return withAlgorithm(entry.hash);
  }
  if (entries) throw new HttpError(422, `Tidak ada baris untuk "${filename}" di file checksum itu.`);
  throw new HttpError(
    422,
    "Format signature tidak dikenali. Yang didukung: SHA-256/384/512, PGP detached (.asc/.sig), dan minisign.",
  );
}

function withAlgorithm(hash: string) {
  const algorithm = BY_LENGTH[hash.length];
  if (!algorithm) throw new HttpError(422, "Panjang hash tidak cocok dengan SHA-256, SHA-384, atau SHA-512.");
  return { algorithm, hash: hash.toLowerCase() };
}
