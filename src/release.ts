import { HttpError, type Target } from "./github";

const RELEASE = /^\/([^/]+\/[^/]+)\/releases\/download\/(.+)\/([^/]+)$/;
const LATEST = /^\/[^/]+\/[^/]+\/releases\/latest\/download\/.+$/;
const SUMS = /(^|[._-])(sha-?(256|512)(sums?)?|shasums?(256|512)?|checksums?)([._-]|$)/i;

/**
 * Cari checksum file release: SHA-256 yang dicatat GitHub, atau file checksum di release yang sama.
 * Dibaca dari halaman release karena API GitHub hanya memberi 60 request per jam untuk tiap IP.
 */
export async function findChecksum(target: Target): Promise<{ checksum: string | null; source?: "github" | "file" }> {
  const match = RELEASE.exec(await releasePath(target));
  if (!match) return { checksum: null };
  const [, repo, tag, file] = match;

  const response = await fetch(`https://github.com/${repo}/releases/expanded_assets/${tag}`, {
    headers: { "user-agent": "gh-proxy-verify" },
  });
  if (!response.ok || new URL(response.url || "https://github.com").hostname !== "github.com") {
    await response.body?.cancel();
    if (response.status === 404) throw new HttpError(404, "Release tidak ditemukan, atau repo-nya privat.");
    throw new HttpError(502, "Daftar file release tidak bisa dibaca dari GitHub.");
  }

  const assets = parseAssets(await response.text());
  const name = decode(file);
  const digest = assets.find((asset) => asset.name === name)?.sha256;
  if (digest) return { checksum: digest, source: "github" };

  const sums =
    assets.find((asset) => new RegExp(`^${escapeRegExp(name)}\\.sha(256|512)(sum)?$`, "i").test(asset.name)) ??
    assets.find((asset) => SUMS.test(asset.name) && !/\.(asc|sig|gpg|minisig|pem|crt|json|sha\d+)$/i.test(asset.name));
  return sums ? { checksum: `https://github.com${sums.path}`, source: "file" } : { checksum: null };
}

/** Link "latest" mengarah ke tag yang bisa berubah, jadi cari dulu tag sebenarnya. */
async function releasePath(target: Target): Promise<string> {
  const { pathname } = new URL(target.url);
  if (!LATEST.test(pathname)) return pathname;
  const response = await fetch(target.url, { method: "HEAD", redirect: "manual" });
  const location = response.headers.get("location");
  if (!location) throw new HttpError(404, "Release tidak ditemukan, atau repo-nya privat.");
  return new URL(location, target.url).pathname;
}

export function parseAssets(html: string): { name: string; path: string; sha256?: string }[] {
  // Potong per link file, supaya hash milik satu file tidak terbaca sebagai milik file lain.
  return html
    .split(/<a\s[^>]*?href="(?=\/[^"]+\/releases\/download\/)/)
    .slice(1)
    .map((part) => {
      const path = part.slice(0, part.indexOf('"')).replaceAll("&amp;", "&");
      return {
        name: decode(path.split("/").pop() ?? ""),
        path,
        sha256: /\bsha256:([0-9a-f]{64})\b/.exec(part)?.[1],
      };
    });
}

function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

const escapeRegExp = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
