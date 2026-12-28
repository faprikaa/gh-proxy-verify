import { parseTarget, TargetError } from "../public/target.js";

export interface Env {
  ASSETS: Fetcher;
  ALLOWED_OWNERS?: string;
  MAX_VERIFY_MB?: string;
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

// Host CDN yang hanya boleh dicapai lewat redirect dari GitHub, tidak lewat input pengguna.
const CDN_HOSTS = new Set([
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "media.githubusercontent.com",
]);

const MAX_REDIRECTS = 5;

export type Target = ReturnType<typeof parseTarget>;

export function resolveTarget(input: string, env: Env): Target {
  let target: Target;
  try {
    target = parseTarget(input);
  } catch (error) {
    if (error instanceof TargetError) throw new HttpError(400, error.message);
    throw error;
  }
  const allowed = (env.ALLOWED_OWNERS ?? "")
    .split(",")
    .map((owner) => owner.trim().toLowerCase())
    .filter(Boolean);
  if (allowed.length && !allowed.includes(target.owner)) {
    throw new HttpError(403, "Owner ini tidak ada di daftar yang diizinkan proxy.");
  }
  return target;
}

/** Fetch ke GitHub. Setiap redirect diperiksa sebelum diikuti. */
export async function fetchGitHub(startUrl: string, init: RequestInit = {}): Promise<Response> {
  let url = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const response = await fetch(url, { ...init, redirect: "manual" });
    const location = response.headers.get("location");
    if (response.status < 300 || response.status >= 400 || !location) {
      return checkResponse(url, response);
    }
    await response.body?.cancel();
    if (init.method === "POST") {
      throw new HttpError(502, "Repo ini sudah pindah. Pakai nama repo yang baru.");
    }
    url = nextHop(url, location);
  }
  throw new HttpError(502, "Terlalu banyak redirect dari GitHub.");
}

function nextHop(from: string, location: string): string {
  const next = new URL(location, from);
  if (next.protocol === "https:" && !next.port && CDN_HOSTS.has(next.hostname)) return next.href;
  try {
    return parseTarget(next.href).url;
  } catch {
    throw new HttpError(404, "File tidak ditemukan, atau repo-nya privat.");
  }
}

async function checkResponse(url: string, response: Response): Promise<Response> {
  const { status } = response;
  const isPage =
    new URL(url).hostname === "github.com" &&
    (response.headers.get("content-type") ?? "").startsWith("text/html");
  if (status < 400 && !isPage) return response;
  if (status === 416) return response;

  await response.body?.cancel();
  // GitHub menjawab 401 untuk repo git yang privat. Jangan diteruskan sebagai 401,
  // supaya git tidak meminta password GitHub lewat proxy.
  if (status === 401 || status === 403 || status === 404 || isPage) {
    throw new HttpError(404, "File tidak ditemukan, atau repo-nya privat.");
  }
  if (status === 429) throw new HttpError(429, "GitHub sedang membatasi request. Coba lagi nanti.");
  throw new HttpError(502, `GitHub menjawab dengan status ${status}.`);
}
