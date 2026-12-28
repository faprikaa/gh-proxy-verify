import { describe, expect, it } from "vitest";
import { buildPrompt, signatureKind } from "../public/prompt.js";
import { parseTarget } from "../public/target.js";

const target = parseTarget("https://github.com/a/b/releases/download/v1/app.zip");
const build = (signature: string, key = "") => buildPrompt({ target, origin: "https://proxy.test", signature, key });

describe("prompt cek lokal", () => {
  it("mengenali jenis signature", () => {
    expect(signatureKind("")).toBe("none");
    expect(signatureKind(`sha256:${"a".repeat(64)}`)).toBe("hash");
    expect(signatureKind("-----BEGIN PGP SIGNATURE-----")).toBe("pgp");
    expect(signatureKind("untrusted comment: x")).toBe("minisign");
    expect(signatureKind("https://github.com/a/b/releases/download/v1/app.zip.minisig")).toBe("minisign");
    expect(signatureKind(`${"a".repeat(64)}  app.zip`)).toBe("sums");
  });

  it("meng-quote input untuk sh dan PowerShell", () => {
    const prompt = build("x'; rm -rf ~; echo 'y");
    expect(prompt).toContain(String.raw`'x'\''; rm -rf ~; echo '\''y' > checksums.txt`);
    expect(prompt).toContain("'x''; rm -rf ~; echo ''y\n'");
  });

  it("mengingatkan kalau public key belum diisi", () => {
    expect(build("-----BEGIN PGP SIGNATURE-----")).toContain("ISI_PUBLIC_KEY_DI_SINI");
    expect(build("-----BEGIN PGP SIGNATURE-----", "KEY")).not.toContain("ISI_PUBLIC_KEY_DI_SINI");
  });
});
