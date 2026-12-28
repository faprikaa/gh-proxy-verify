// Menyusun perintah cek lokal. Nilai dari pengguna selalu di-quote sesuai shell tujuannya.

/** @typedef {"powershell" | "cmd" | "linux" | "macos"} Shell */
/** @typedef {{ save(value: string, name: string): string[], download(link: string, name: string): string }} Writer */

/** @param {string} text */
const sh = (text) => `'${text.replace(/'/g, `'\\''`)}'`;
// PowerShell juga menganggap kutip tunggal melengkung sebagai kutip.
/** @param {string} text */
const ps = (text) => `'${text.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;

/** @param {string} text */
export function asLink(text) {
  if (!/^https?:\/\/\S+$/i.test(text.trim())) return null;
  try {
    // href sudah meng-encode kutip ganda, jadi aman di dalam "..." milik cmd.
    return new URL(text.trim()).href;
  } catch {
    return null;
  }
}

/**
 * @param {string} signature
 * @returns {"none" | "pgp" | "minisign" | "checksum"}
 */
export function signatureKind(signature) {
  const text = signature.trim();
  if (!text) return "none";
  const link = asLink(text);
  if (link) {
    const { pathname } = new URL(link);
    if (/\.(asc|sig|gpg|pgp)$/i.test(pathname)) return "pgp";
    if (/\.minisig$/i.test(pathname)) return "minisign";
    return "checksum";
  }
  if (text.includes("-----BEGIN PGP")) return "pgp";
  if (unwrap(text).startsWith("untrusted comment:")) return "minisign";
  return "checksum";
}

/**
 * @param {Shell} shell
 * @param {{
 *   target: { url: string, filename: string },
 *   origin: string,
 *   signature: string,
 *   key: string,
 *   checksum?: { algorithm: string, hash: string } | null,
 * }} input
 */
export function buildCommand(shell, { target, origin, signature, key, checksum }) {
  const file = target.filename;
  const kind = signatureKind(signature);
  const s = SHELLS[shell];
  /** @param {string} value @param {string} name */
  const put = (value, name) => {
    const link = asLink(value);
    return link ? [s.download(`${origin}/${link}`, name)] : s.save(`${value.trim()}\n`, name);
  };

  const lines = [...s.start, s.download(`${origin}/${target.url}`, file)];
  if (kind === "pgp") {
    lines.push(
      ...put(signature, "file.sig"),
      ...put(key, "key.asc"),
      "mkdir gnupg",
      "gpg --homedir ./gnupg --import key.asc",
      `gpg --homedir ./gnupg --verify file.sig ${s.quote(file)}`,
    );
  } else if (kind === "minisign") {
    lines.push(
      ...put(unwrap(signature), "file.minisig"),
      ...put(minisignKey(key), "key.pub"),
      `minisign -Vm ${s.quote(file)} -x file.minisig -p key.pub`,
    );
  }
  lines.push(
    kind === "checksum" && checksum
      ? s.compare(file, checksum.algorithm.replace("SHA-", ""), checksum.hash)
      : s.hash(file),
  );
  return `${lines.join("\n")}\n`;
}

const GOOD = "COCOK";
const BAD = "TIDAK COCOK, jangan dipakai";

/** @param {(bits: string) => string} hasher */
const unix = (hasher) => ({
  quote: sh,
  start: ['cd "$(mktemp -d)"'],
  /** @type {Writer["download"]} */
  download: (link, name) => `curl -fL -o ${sh(name)} ${sh(link)}`,
  /** @type {Writer["save"]} */
  save: (value, name) => [`printf %s ${sh(value)} > ${name}`],
  /** @param {string} file */
  hash: (file) => `${hasher("256")} ${sh(file)}`,
  /** @param {string} file @param {string} bits @param {string} hash */
  compare: (file, bits, hash) =>
    `[ "$(${hasher(bits)} ${sh(file)} | cut -d' ' -f1)" = ${sh(hash)} ] && echo '${GOOD}' || echo '${BAD}'`,
});

const SHELLS = {
  linux: unix((bits) => `sha${bits}sum`),
  macos: unix((bits) => `shasum -a ${bits}`),
  powershell: {
    quote: ps,
    start: ['cd (mkdir (Join-Path $env:TEMP "gh-verify-$(Get-Random)"))'],
    /** @type {Writer["download"]} */
    download: (link, name) => `curl.exe -fL -o ${ps(name)} ${ps(link)}`,
    /** @type {Writer["save"]} */
    save: (value, name) => [`[IO.File]::WriteAllText("$PWD\\${name}", ${ps(value)})`],
    /** @param {string} file */
    hash: (file) => `(Get-FileHash ${ps(file)} -Algorithm SHA256).Hash.ToLower()`,
    /** @param {string} file @param {string} bits @param {string} hash */
    compare: (file, bits, hash) =>
      `if ((Get-FileHash ${ps(file)} -Algorithm SHA${bits}).Hash -eq ${ps(hash)}) { '${GOOD}' } else { '${BAD}' }`,
  },
  cmd: {
    /** @param {string} text */
    quote: (text) => `"${text}"`,
    start: ['set "D=%TEMP%\\gh-verify-%RANDOM%%RANDOM%"', 'mkdir "%D%"', 'cd /d "%D%"'],
    /** @type {Writer["download"]} */
    download: (link, name) => `curl.exe -fL -o "${name}" "${link}"`,
    // cmd tidak bisa menulis teks multi-baris dengan aman, jadi lewat base64.
    /** @type {Writer["save"]} */
    save: (value, name) => [
      ...(base64(value).match(/.{1,1000}/g) ?? []).map((part) => `>>${name}.b64 echo ${part}`),
      `certutil -f -decode ${name}.b64 ${name} >nul`,
    ],
    /** @param {string} file */
    hash: (file) => `certutil -hashfile "${file}" SHA256`,
    /** @param {string} file @param {string} bits @param {string} hash */
    compare: (file, bits, hash) =>
      `certutil -hashfile "${file}" SHA${bits} | findstr /i /x "${hash}" >nul && echo ${GOOD} || echo ${BAD}`,
  },
};

/** @param {string} text */
function base64(text) {
  let binary = "";
  for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Tauri membungkus file minisign dengan base64; program minisign butuh bentuk aslinya.
 * @param {string} text
 */
function unwrap(text) {
  try {
    const decoded = atob(text.trim());
    if (decoded.startsWith("untrusted comment:")) return decoded.trim();
  } catch {
    // Bukan base64.
  }
  return text.trim();
}

/** @param {string} key */
function minisignKey(key) {
  const text = unwrap(key);
  return asLink(text) || text.startsWith("untrusted comment:") ? text : `untrusted comment: minisign public key\n${text}`;
}
