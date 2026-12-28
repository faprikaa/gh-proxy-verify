// Menjalankan perintah cek lokal dengan shell asli dan file rilis asli.
// Pakai: node test/local-commands.mjs <origin> <powershell|pwsh|cmd|linux|macos>
import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildCommand } from "../public/commands.js";
import { parseTarget } from "../public/target.js";

const [origin, runner] = process.argv.slice(2);
const shell = runner === "pwsh" ? "powershell" : runner;
const base = "https://github.com/jedisct1/minisign/releases/download/2.0.1/";
const file = `${base}minisign-2.0.1-linux.tar.gz`;
const hash = "a6e6f0eb5affcd13b730fcd04acc0537c9260ef03eee0b510af2c35255c4273d";
const minisignKey = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
const restic = "https://github.com/restic/restic/releases/download/v0.20.0/restic-0.20.0.tar.gz";

const text = async (url) => {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.text();
};
const minisig = await text(`${origin}/${file}.minisig`);
const pgpKey = await text("https://restic.net/gpg-key-alex.asc");
const checksum = (value) => ({ signature: value, checksum: { algorithm: "SHA-256", hash: value } });

const cases = [
  ["hash saja", file, {}, hash],
  ["checksum cocok", file, checksum(hash), /^COCOK/m],
  ["checksum salah", file, checksum("0".repeat(64)), /^TIDAK COCOK/m],
  ["minisign teks", file, { signature: minisig, key: minisignKey }, "Signature and comment signature verified"],
  ["minisign link", file, { signature: `${file}.minisig`, key: minisignKey }, "Signature and comment signature verified"],
  ["minisign salah file", `${base}minisign-2.0.1-macos.zip`, { signature: minisig, key: minisignKey }, "Signature verification failed"],
  ["PGP teks", restic, { signature: await text(`${origin}/${restic}.asc`), key: pgpKey }, "Good signature"],
  ["PGP link", restic, { signature: `${restic}.asc`, key: pgpKey }, "Good signature"],
  ["PGP salah file", file, { signature: `${restic}.asc`, key: pgpKey }, "BAD signature"],
];

// Perintah dikirim lewat stdin, sama seperti kalau ditempel ke terminal.
const RUN = {
  linux: ["bash", []],
  macos: ["zsh", []],
  cmd: ["cmd.exe", ["/q", "/d"]],
  powershell: ["powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "-"]],
  pwsh: ["pwsh", ["-NoProfile", "-NonInteractive", "-Command", "-"]],
};

let failed = 0;
for (const [name, url, extra, expected] of cases) {
  const command = buildCommand(shell, { target: parseTarget(url), origin, signature: "", key: "", ...extra });
  const [program, args] = RUN[runner];
  // PowerShell yang membaca dari stdin butuh baris kosong untuk menutup blok.
  // Output ke file, bukan pipe: daemon yang dijalankan gpg menahan pipe tetap terbuka.
  const log = join(mkdtempSync(join(tmpdir(), "gh-verify-test-")), "output.txt");
  const fd = openSync(log, "w");
  const { error } = spawnSync(program, args, { input: `${command}\n`, stdio: ["pipe", fd, fd], timeout: 120_000 });
  closeSync(fd);
  const output = `${readFileSync(log, "utf8")}\n${error ?? ""}`;
  const ok = typeof expected === "string" ? output.includes(expected) : expected.test(output.replace(/^.*>/gm, ""));
  console.log(`${ok ? "ok  " : "GAGAL"} ${runner}: ${name}`);
  if (!ok) {
    failed++;
    console.log(output.slice(-3000));
  }
}
process.exit(failed ? 1 : 0);
