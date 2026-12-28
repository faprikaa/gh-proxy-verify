// Dipakai bersama oleh Worker dan halaman web.

/** @type {Record<number, "SHA-256" | "SHA-384" | "SHA-512">} */
const BY_LENGTH = { 64: "SHA-256", 96: "SHA-384", 128: "SHA-512" };

export class ChecksumError extends Error {}

/**
 * Terima hash polos, "sha256:<hash>", atau isi file checksum (format GNU dan BSD).
 * @param {string} text
 * @param {string} filename
 */
export function parseChecksum(text, filename) {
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
  if (entries) throw new ChecksumError(`Tidak ada baris untuk "${filename}" di file checksum itu.`);
  throw new ChecksumError(
    "Format signature tidak dikenali. Yang didukung: SHA-256/384/512, PGP detached (.asc/.sig), dan minisign.",
  );
}

/** @param {string} hash */
function withAlgorithm(hash) {
  const algorithm = BY_LENGTH[hash.length];
  if (!algorithm) throw new ChecksumError("Panjang hash tidak cocok dengan SHA-256, SHA-384, atau SHA-512.");
  return { algorithm, hash: hash.toLowerCase() };
}
