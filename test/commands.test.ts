import { describe, expect, it } from "vitest";
import { asLink, buildCommand, signatureKind } from "../public/commands.js";
import { parseTarget } from "../public/target.js";

const target = parseTarget("https://github.com/a/b/releases/download/v1/app.zip");
const input = { target, origin: "https://proxy.test", signature: "", key: "" };
const PGP = "-----BEGIN PGP SIGNATURE-----";

describe("perintah cek lokal", () => {
  it("mengenali jenis signature", () => {
    expect(signatureKind("")).toBe("none");
    expect(signatureKind("a".repeat(64))).toBe("checksum");
    expect(signatureKind(PGP)).toBe("pgp");
    expect(signatureKind("untrusted comment: x")).toBe("minisign");
    expect(signatureKind(btoa("untrusted comment: x"))).toBe("minisign");
    expect(signatureKind("https://github.com/a/b/releases/download/v1/app.zip.minisig")).toBe("minisign");
    expect(signatureKind("https://github.com/a/b/releases/download/v1/SHA256SUMS")).toBe("checksum");
  });

  it("membandingkan hash di setiap shell", () => {
    const checksum = { algorithm: "SHA-512", hash: "b".repeat(128) };
    const build = (shell: any) => buildCommand(shell, { ...input, signature: checksum.hash, checksum });
    expect(build("linux")).toContain("sha512sum 'app.zip'");
    expect(build("macos")).toContain("shasum -a 512 'app.zip'");
    expect(build("powershell")).toContain("-Algorithm SHA512");
    expect(build("cmd")).toContain('certutil -hashfile "app.zip" SHA512');
    for (const shell of ["linux", "macos", "powershell", "cmd"]) expect(build(shell)).toContain(checksum.hash);
  });

  it("meng-quote teks yang ditempel", () => {
    const nasty = `${PGP}\n'; calc; echo "%PATH%" & calc \u2019; calc`;
    const build = (shell: any) => buildCommand(shell, { ...input, signature: nasty, key: "k" });
    expect(build("linux")).toContain(String.raw`'\''; calc; echo`);
    expect(build("powershell")).toContain(`''; calc; echo "%PATH%" & calc \u2019\u2019; calc`);
    expect(build("cmd")).not.toContain("calc");
  });

  it("meng-encode kutip ganda di link", () => {
    expect(asLink('https://github.com/a/b/raw/main/x"&calc')).toBe("https://github.com/a/b/raw/main/x%22&calc");
    expect(asLink("bukan link")).toBeNull();
  });
});
