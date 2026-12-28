import { blake2b } from "@noble/hashes/blake2.js";
import { HttpError } from "./github";

export type HashName = "SHA-256" | "SHA-384" | "SHA-512" | "BLAKE2b-512";

/** Satu hash atas `prefix + isi file + suffix`. Format PGP butuh tambahan itu. */
export interface HashJob {
  algorithm: HashName;
  prefix?: Uint8Array;
  suffix?: Uint8Array;
}

export interface Digest {
  size: number;
  /** Urutannya sama dengan daftar job. */
  hashes: Uint8Array[];
  content?: Uint8Array;
}

interface Hasher {
  update(chunk: Uint8Array): Promise<void> | void;
  finish(): Promise<Uint8Array>;
}

/** Hitung semua hash sambil file mengalir, tanpa menyimpan filenya di memori. */
export async function digestStream(
  response: Response,
  jobs: HashJob[],
  maxBytes: number,
  keepContent = false,
): Promise<Digest> {
  const tooBig = () =>
    new HttpError(
      413,
      `File lebih besar dari batas verifikasi server (${Math.floor(maxBytes / 1024 / 1024)} MB). Pakai cek lokal.`,
    );
  if (Number(response.headers.get("content-length") ?? 0) > maxBytes) {
    await response.body?.cancel();
    throw tooBig();
  }

  const hashers = jobs.map((job) => createHasher(job.algorithm));
  await Promise.all(hashers.map((hasher, i) => jobs[i].prefix && hasher.update(jobs[i].prefix!)));

  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = (response.body ?? new Blob([]).stream()).getReader();
  for (;;) {
    const { done, value } = await reader.read().catch(() => {
      throw new HttpError(502, "Koneksi ke GitHub terputus saat membaca file. Coba lagi.");
    });
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      throw tooBig();
    }
    if (keepContent) chunks.push(value);
    await Promise.all(hashers.map((hasher) => hasher.update(value)));
  }

  const hashes = await Promise.all(
    hashers.map(async (hasher, i) => {
      if (jobs[i].suffix) await hasher.update(jobs[i].suffix!);
      return hasher.finish();
    }),
  );
  const content = keepContent ? new Uint8Array(await new Blob(chunks).arrayBuffer()) : undefined;
  return { size, hashes, content };
}

function createHasher(algorithm: HashName): Hasher {
  if (algorithm === "BLAKE2b-512") {
    const hash = blake2b.create({ dkLen: 64 });
    return { update: (chunk) => void hash.update(chunk), finish: async () => hash.digest() };
  }
  const stream = new crypto.DigestStream(algorithm);
  const writer = stream.getWriter();
  return {
    update: (chunk) => writer.write(chunk),
    async finish() {
      await writer.close();
      return new Uint8Array(await stream.digest);
    },
  };
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
