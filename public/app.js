import { buildPrompt, signatureKind } from "./prompt.js";
import { parseTarget } from "./target.js";

const $ = (id) => document.getElementById(id);
const link = $("link");
const signature = $("signature");
const key = $("key");
const check = $("check");
const copyPrompt = $("copy-prompt");

let target = null;
let result = null;
let request = null;

function update() {
  // Hasil lama tidak berlaku lagi begitu salah satu input berubah.
  request?.abort();
  request = null;
  result = null;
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
  $("key-field").hidden = kind === "none" || kind === "hash" || kind === "sums";
  check.disabled = !isFile || kind === "none";
  copyPrompt.disabled = !isFile;
  renderPrompt();
}

function renderPrompt() {
  const ready = target?.kind === "file";
  $("preview").hidden = !ready;
  $("prompt").textContent = ready
    ? buildPrompt({
        target,
        origin: location.origin,
        signature: signature.value,
        key: $("key-field").hidden ? "" : key.value,
        result,
      })
    : "";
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
      result = body;
      renderPrompt();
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
    checksum: "Isi file cocok dengan checksum yang kamu masukkan.",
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

for (const field of [link, signature, key]) field.addEventListener("input", update);
$("verify").addEventListener("submit", runCheck);
$("copy-link").addEventListener("click", (event) => copy(event.currentTarget, $("proxied").value));
copyPrompt.addEventListener("click", () => copy(copyPrompt, $("prompt").textContent));
$("proxied").addEventListener("focus", (event) => event.currentTarget.select());
update();
