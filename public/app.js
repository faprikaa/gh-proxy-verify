import { parseChecksum } from "./checksum.js";
import { asLink, buildCommand, signatureKind } from "./commands.js";
import { parseTarget } from "./target.js";

const $ = (id) => document.getElementById(id);
const link = $("link");
const signature = $("signature");
const key = $("key");
const check = $("check");
const copyCommand = $("copy-command");
const shells = [...document.querySelectorAll("input[name=shell]")];

let target = null;
let request = null;
let checksumRequest = null;
let lookup = null;
// "github" atau "file" kalau isi kolom signature berasal dari pencarian otomatis.
let autoSource = null;

function update() {
  // Hasil lama tidak berlaku lagi begitu salah satu input berubah.
  request?.abort();
  request = null;
  $("result").hidden = true;
  check.textContent = "Verifikasi di server";

  let problem = "";
  try {
    target = parseTarget(link.value);
    if (target.kind === "git") throw new Error("Tempel link repo atau link filenya.");
  } catch (error) {
    target = null;
    if (link.value.trim()) problem = error.message;
  }
  $("link-hint").textContent = problem;
  link.setAttribute("aria-invalid", String(Boolean(problem)));

  const isRepo = target?.kind === "repo";
  const isFile = target?.kind === "file";
  $("output").hidden = !target;
  if (target) {
    const proxied = `${location.origin}/${target.url}`;
    $("proxied-label").textContent = isRepo ? "Perintah clone" : "Link proxy";
    $("proxied").value = isRepo ? `git clone ${proxied}` : proxied;
    $("download").hidden = isRepo;
    $("download").href = proxied;
  }
  const kind = signatureKind(signature.value);
  $("key-field").hidden = kind !== "pgp" && kind !== "minisign";
  check.disabled = !isFile || kind === "none";
  $("local").hidden = !isFile;
  updateCommand(kind);
}

function setSignature(value, source) {
  if (signature.value !== value) signature.value = value;
  autoSource = source;
  $("signature-hint").textContent =
    { github: "SHA-256 diambil otomatis dari halaman release GitHub.", file: "File checksum ditemukan otomatis di release yang sama." }[
      source
    ] ?? "";
}

/** Cari checksum release, lalu langsung verifikasi. Isian dari pengguna tidak pernah ditimpa. */
function findChecksum() {
  lookup?.abort();
  lookup = null;
  if (target?.kind !== "file" || signature.value.trim()) return;
  if (!/\/releases\/(latest\/)?download\//.test(target.url)) {
    $("signature-hint").textContent = "GitHub tidak mencatat checksum untuk jenis link ini.";
    return;
  }
  const current = (lookup = new AbortController());
  $("signature-hint").textContent = "Mencari checksum…";
  setTimeout(async () => {
    if (current.signal.aborted) return;
    let body;
    try {
      const response = await fetch(`/api/checksum?url=${encodeURIComponent(target.url)}`, { signal: current.signal });
      body = await response.json();
    } catch {
      body = { error: "Checksum gagal dicari." };
    }
    if (current.signal.aborted) return;
    if (!body.checksum) {
      $("signature-hint").textContent = body.error ?? "Release ini tidak menyediakan checksum. Isi sendiri kalau punya.";
      return;
    }
    setSignature(body.checksum, body.source);
    update();
    $("verify").requestSubmit();
  }, 400);
}

function updateCommand(kind) {
  checksumRequest?.abort();
  checksumRequest = null;
  if (target?.kind !== "file") return;

  const needsKey = kind === "pgp" || kind === "minisign";
  if (needsKey && !key.value.trim()) return showCommand("", "Isi public key dulu.");
  if (kind !== "checksum") {
    const tool = { pgp: "gpg", minisign: "minisign" }[kind];
    const good = { pgp: "Good signature", minisign: "Signature and comment signature verified" }[kind];
    return showCommand(
      command(),
      tool
        ? `Butuh program ${tool} di laptop. Hasil yang benar: "${good}". Cocokkan juga key-nya dengan sumber resmi.`
        : "Perintah ini hanya menampilkan SHA-256. Isi signature atau checksum supaya ada pembandingnya.",
    );
  }

  const sumsLink = asLink(signature.value);
  if (!sumsLink) return showChecksum(signature.value);
  // Ambil file checksum di sini, supaya perintahnya cukup membandingkan satu hash.
  const current = (checksumRequest = new AbortController());
  showCommand("", "Mengambil file checksum…");
  setTimeout(async () => {
    if (current.signal.aborted) return;
    try {
      const response = await fetch(`/${sumsLink}`, { signal: current.signal });
      const text = await response.text();
      if (current.signal.aborted) return;
      if (response.ok) showChecksum(text);
      else showCommand("", text.trim());
    } catch {
      if (!current.signal.aborted) showCommand("", "File checksum gagal diambil. Coba lagi.");
    }
  }, 400);
}

function showChecksum(text) {
  try {
    const checksum = parseChecksum(text, target.filename);
    showCommand(command(checksum), 'Hasil yang benar: "COCOK".');
  } catch (error) {
    showCommand("", error.message);
  }
}

function command(checksum) {
  return buildCommand(shells.find((shell) => shell.checked).value, {
    target,
    origin: location.origin,
    signature: signature.value,
    key: key.value,
    checksum,
  });
}

function showCommand(text, hint) {
  $("command").textContent = text;
  $("command").hidden = !text;
  $("command-hint").textContent = hint;
  copyCommand.disabled = !text;
}

function currentShell() {
  const platform = navigator.userAgentData?.platform ?? navigator.userAgent;
  if (/win/i.test(platform)) return "powershell";
  return /mac/i.test(platform) ? "macos" : "linux";
}

async function copy(button, text) {
  const label = button.dataset.label ?? (button.dataset.label = button.textContent);
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Tersalin";
  } catch {
    button.textContent = "Gagal menyalin";
  }
  clearTimeout(button.timer);
  button.timer = setTimeout(() => (button.textContent = label), 1800);
}

async function runCheck(event) {
  event.preventDefault();
  if (check.disabled) return;
  const current = (request = new AbortController());
  check.disabled = true;
  check.textContent = "Memeriksa…";
  $("result").hidden = true;
  try {
    const response = await fetch("/api/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url: target.url,
        signature: signature.value,
        key: $("key-field").hidden ? "" : key.value,
      }),
      signal: current.signal,
    });
    const body = await response.json().catch(() => ({
      // Cloudflare membalas HTML, bukan JSON, kalau Worker kehabisan CPU.
      error: "Server berhenti sebelum selesai, biasanya karena filenya terlalu besar. Pakai cek lokal.",
    }));
    if (current.signal.aborted) return;
    if (response.ok) {
      showResult(body);
    } else {
      showMessage("Belum bisa diperiksa", body.error);
    }
  } catch {
    if (current.signal.aborted) return;
    showMessage("Belum bisa diperiksa", "Koneksi ke server terputus. Coba lagi.");
  }
  request = null;
  check.disabled = false;
  check.textContent = "Verifikasi di server";
}

function showMessage(title, text, state = "error", rows = []) {
  const box = $("result");
  const heading = document.createElement("strong");
  heading.textContent = title;
  const paragraph = document.createElement("p");
  paragraph.textContent = text;
  const list = document.createElement("dl");
  for (const [name, value] of rows) {
    if (!value) continue;
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = name;
    detail.textContent = value;
    list.append(term, detail);
  }
  box.dataset.state = state;
  box.replaceChildren(heading, paragraph, ...(list.children.length ? [list] : []));
  box.hidden = false;
}

function showResult(body) {
  const success = {
    checksum:
      {
        github: "Isi file sama dengan yang tercatat di GitHub. Ini belum membuktikan siapa pembuatnya.",
        file: "Isi file cocok dengan file checksum di release ini. Ini belum membuktikan siapa pembuatnya.",
      }[autoSource] ?? "Isi file cocok dengan checksum yang kamu masukkan.",
    pgp: "File ditandatangani oleh key ini. Cocokkan fingerprint-nya dengan sumber resmi.",
    minisign: "File ditandatangani oleh key ini. Cocokkan public key-nya dengan sumber resmi.",
  }[body.method];
  showMessage(
    body.valid ? "Valid" : "Tidak valid, jangan dipakai",
    body.valid ? success : body.reason,
    body.valid ? "valid" : "invalid",
    [
      ["Peringatan", body.warnings?.join(" ")],
      ["Penandatangan", body.signer?.userIDs?.join(", ")],
      [body.method === "minisign" ? "Key ID" : "Fingerprint", body.signer?.fingerprint],
      ["Ditandatangani", body.signedAt && new Date(body.signedAt).toLocaleString("id-ID")],
      ["Komentar", body.trustedComment],
      ["Metode", `${body.method}, ${body.algorithm}`],
      ["File", `${body.file} (${body.size.toLocaleString("id-ID")} byte)`],
      ["SHA-256", body.sha256],
    ],
  );
}

link.addEventListener("input", () => {
  if (autoSource) setSignature("", null);
  update();
  findChecksum();
});
signature.addEventListener("input", () => {
  lookup?.abort();
  setSignature(signature.value, null);
  update();
});
key.addEventListener("input", update);
$("verify").addEventListener("submit", runCheck);
$("copy-link").addEventListener("click", (event) => copy(event.currentTarget, $("proxied").value));
copyCommand.addEventListener("click", () => copy(copyCommand, $("command").textContent));
for (const shell of shells) shell.addEventListener("change", () => updateCommand(signatureKind(signature.value)));
$("proxied").addEventListener("focus", (event) => event.currentTarget.select());
shells.find((shell) => shell.value === currentShell()).checked = true;
update();
