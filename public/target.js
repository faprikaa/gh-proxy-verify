// Dipakai bersama oleh Worker dan halaman web, supaya aturannya cuma ada di satu tempat.

const OWNER = "[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?";
const REPO = "[A-Za-z0-9._-]+";

const GITHUB_FILE = new RegExp(
  `^/(${OWNER})/${REPO}/(?:releases/download/[^/]+/.+|releases/latest/download/.+|archive/.+|raw/.+|zipball/.+|tarball/.+)$`,
);
const GITHUB_BLOB = new RegExp(`^/(${OWNER})/(${REPO})/blob/(.+)$`);
const GITHUB_GIT = new RegExp(`^/(${OWNER})/${REPO}/(info/refs|git-upload-pack)$`);
const GITHUB_REPO = new RegExp(`^/(${OWNER})/(${REPO})/?$`);
const GITHUB_KEY = new RegExp(`^/(${OWNER})\\.gpg$`);
const OWNER_PATH = new RegExp(`^/(${OWNER})/.+/.+$`);

export class TargetError extends Error {}

/**
 * Baca link GitHub dan pastikan jenisnya memang boleh diproxy.
 * @param {string} input
 * @returns {{ url: string, owner: string, kind: "file" | "git" | "key" | "repo", filename: string }}
 */
export function parseTarget(input) {
  let text = String(input ?? "").trim();
  if (!text) throw new TargetError("Link masih kosong.");
  // Sebagian klien dan proxy meringkas "https://" menjadi "https:/".
  text = text.replace(/^(https?):\/+/i, "$1://");
  if (!/^[a-z][a-z0-9+.-]*:/i.test(text)) text = `https://${text}`;

  let url;
  try {
    url = new URL(text);
  } catch {
    throw new TargetError("Link tidak valid.");
  }
  if (url.protocol === "http:") url.protocol = "https:";
  if (url.protocol !== "https:" || url.port || url.username || url.password) {
    throw new TargetError("Pakai link https GitHub biasa, tanpa port atau login.");
  }
  url.hash = "";

  const path = url.pathname;
  let match;
  switch (url.hostname) {
    case "www.github.com":
    case "github.com": {
      url.hostname = "github.com";
      if ((match = GITHUB_BLOB.exec(path))) {
        url.pathname = `/${match[1]}/${match[2]}/raw/${match[3]}`;
        url.search = "";
        return done(url, match[1], "file");
      }
      if ((match = GITHUB_FILE.exec(path))) return done(url, match[1], "file");
      if ((match = GITHUB_GIT.exec(path))) {
        if (match[2] === "info/refs" && url.search !== "?service=git-upload-pack") {
          throw new TargetError("Proxy ini hanya mendukung git clone dan fetch, bukan push.");
        }
        return done(url, match[1], "git");
      }
      if ((match = GITHUB_KEY.exec(path))) return done(url, match[1], "key");
      if ((match = GITHUB_REPO.exec(path))) {
        url.pathname = `/${match[1]}/${match[2].replace(/\.git$/, "")}.git`;
        url.search = "";
        return done(url, match[1], "repo");
      }
      break;
    }
    case "raw.githubusercontent.com":
    case "gist.githubusercontent.com":
    case "codeload.github.com":
      if ((match = OWNER_PATH.exec(path))) return done(url, match[1], "file");
      break;
  }
  throw new TargetError(
    "Link ini tidak didukung. Pakai link file release, raw, blob, archive, atau repo GitHub.",
  );
}

function done(url, owner, kind) {
  return { url: url.href, owner: owner.toLowerCase(), kind, filename: filenameOf(url) };
}

/** Nama file yang aman dipakai di perintah shell. */
function filenameOf(url) {
  let name = url.pathname.split("/").pop() ?? "";
  try {
    name = decodeURIComponent(name);
  } catch {
    // Biarkan apa adanya; karakter anehnya dibuang di bawah.
  }
  name = name.replace(/[^A-Za-z0-9._+-]/g, "_").replace(/^[.-]+/, "");
  return name || "download";
}
