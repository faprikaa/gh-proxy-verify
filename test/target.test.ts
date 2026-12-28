import { describe, expect, it } from "vitest";
import { parseTarget } from "../public/target.js";

describe("parseTarget", () => {
  it.each([
    ["github.com/a/b/releases/download/v1/x.zip", "https://github.com/a/b/releases/download/v1/x.zip", "file"],
    ["https:/github.com/a/b/archive/refs/tags/v1.tar.gz", "https://github.com/a/b/archive/refs/tags/v1.tar.gz", "file"],
    ["https://github.com/a/b/blob/main/x.sh?plain=1#L3", "https://github.com/a/b/raw/main/x.sh", "file"],
    ["https://raw.githubusercontent.com/a/b/main/x.sh", "https://raw.githubusercontent.com/a/b/main/x.sh", "file"],
    ["https://github.com/a/b", "https://github.com/a/b.git", "repo"],
    ["https://github.com/a/b.git", "https://github.com/a/b.git", "repo"],
    ["https://github.com/a.gpg", "https://github.com/a.gpg", "key"],
    [
      "https://github.com/a/b.git/info/refs?service=git-upload-pack",
      "https://github.com/a/b.git/info/refs?service=git-upload-pack",
      "git",
    ],
  ])("menerima %s", (input, url, kind) => {
    expect(parseTarget(input)).toMatchObject({ url, kind, owner: "a" });
  });

  it.each([
    "",
    "https://example.com/a/b/raw/main/x",
    "https://github.com.evil.test/a/b/raw/main/x",
    "https://github.com@evil.test/a/b/raw/main/x",
    "https://user:pw@github.com/a/b/raw/main/x",
    "https://github.com:8443/a/b/raw/main/x",
    "ftp://github.com/a/b/raw/main/x",
    "https://github.com/login",
    "https://github.com/login/oauth/authorize",
    "https://github.com/a/b/raw/../../../login",
    "https://github.com/a/b/raw/%2e%2e/%2e%2e/%2e%2e/login",
    "https://github.com/a/b/git-receive-pack",
    "https://github.com/a/b/info/refs?service=git-receive-pack",
    "https://release-assets.githubusercontent.com/a/b/c",
    "http://169.254.169.254/latest/meta-data",
  ])("menolak %s", (input) => {
    expect(() => parseTarget(input)).toThrow();
  });

  it("membuang karakter shell dari nama file", () => {
    expect(parseTarget("https://github.com/a/b/raw/main/x'$(id)`;.sh").filename).toBe("x___id___.sh");
    expect(parseTarget("https://github.com/a/b/raw/main/-rf").filename).toBe("rf");
  });
});
