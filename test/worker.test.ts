import { blake2b } from "@noble/hashes/blake2.js";
import { SELF } from "cloudflare:test";
import * as openpgp from "openpgp";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const FILE = "https://github.com/a/b/releases/download/v1/app.zip";
const CDN = "https://release-assets.githubusercontent.com/x/app.zip?sig=1";
// Lebih dari satu chunk, supaya jalur streaming ikut teruji.
const CONTENT = new Uint8Array(300_000).map((_, i) => (i * 31) % 251);

type Route = (request: Request) => Response | Promise<Response>;
let routes: Record<string, Route>;
let seen: Request[];

const chunked = (bytes: Uint8Array) =>
  new ReadableStream({
    start(controller) {
      for (let i = 0; i < bytes.length; i += 65_536) controller.enqueue(bytes.slice(i, i + 65_536));
      controller.close();
    },
  });
const redirect = (location: string) => () => new Response(null, { status: 302, headers: { location } });

beforeEach(() => {
  seen = [];
  routes = {
    [FILE]: redirect(CDN),
    [CDN]: () => new Response(chunked(CONTENT), { headers: { "set-cookie": "a=1", etag: '"e"' } }),
  };
  vi.stubGlobal("fetch", async (input: RequestInfo, init?: RequestInit) => {
    const request = new Request(input, init);
    seen.push(request);
    const route = routes[request.url];
    if (!route) throw new Error(`Request tidak terduga: ${request.url}`);
    return route(request);
  });
});
afterEach(() => vi.unstubAllGlobals());

const get = (path: string, init?: RequestInit) => SELF.fetch(`https://proxy.test/${path}`, init);
async function verify(body: Record<string, string>) {
  const response = await SELF.fetch("https://proxy.test/api/verify", {
    method: "POST",
    body: JSON.stringify({ url: FILE, ...body }),
  });
  return { status: response.status, body: await response.json<any>() };
}
const hex = (bytes: ArrayBuffer | Uint8Array) =>
  [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const bytes = (text: string) => new TextEncoder().encode(text);
const join = (...parts: Uint8Array[]) => new Uint8Array(parts.flatMap((part) => [...part]));

describe("proxy", () => {
  it("meneruskan file dan mengikuti redirect ke CDN GitHub", async () => {
    const response = await get(FILE);
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(CONTENT);
    expect(response.headers.get("etag")).toBe('"e"');
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(response.headers.get("content-security-policy")).toContain("sandbox");
  });

  it("tidak meneruskan kredensial atau IP pengunjung", async () => {
    await get(FILE, {
      headers: { authorization: "Bearer x", cookie: "a=1", "x-forwarded-for": "1.2.3.4", range: "bytes=0-9" },
    }).then((response) => response.arrayBuffer());
    expect(seen).toHaveLength(2);
    for (const { headers } of seen) {
      for (const name of ["authorization", "cookie", "x-forwarded-for"]) expect(headers.get(name)).toBeNull();
      expect(headers.get("range")).toBe("bytes=0-9");
    }
  });

  it("tidak memakai header kompresi dari GitHub setelah body dibuka", async () => {
    routes[CDN] = () => new Response("halo", { headers: { "content-encoding": "gzip", "content-length": "99" } });
    const response = await get(FILE);
    expect(response.headers.get("content-encoding")).toBeNull();
    expect(response.headers.get("content-length")).not.toBe("99");
    await response.body?.cancel();
  });

  it("menolak redirect ke luar file GitHub", async () => {
    for (const location of ["https://evil.test/x", "https://github.com/login?return_to=x", "http://127.0.0.1/"]) {
      routes[FILE] = redirect(location);
      expect((await get(FILE)).status).toBe(404);
    }
  });

  it("menolak halaman HTML github.com dan menyembunyikan 401", async () => {
    routes[FILE] = () => new Response("<form>", { headers: { "content-type": "text/html" } });
    expect((await get(FILE)).status).toBe(404);
    routes[FILE] = () => new Response("", { status: 401, headers: { "www-authenticate": "Basic" } });
    const response = await get(FILE);
    expect(response.status).toBe(404);
    expect(response.headers.get("www-authenticate")).toBeNull();
  });

  it("menolak host lain dan method lain", async () => {
    expect((await get("https://example.com/a/b/c")).status).toBe(400);
    expect((await get(FILE, { method: "DELETE" })).status).toBe(405);
    expect(seen).toHaveLength(0);
  });

  it("menyajikan halaman utama dengan CSP", async () => {
    const response = await get("");
    expect(await response.text()).toContain("Salin perintah");
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
  });
});

describe("checksum", () => {
  it.each(["SHA-256", "SHA-384", "SHA-512"])("%s", async (algorithm) => {
    const hash = hex(await crypto.subtle.digest(algorithm, CONTENT));
    expect((await verify({ signature: hash.toUpperCase() })).body).toMatchObject({ valid: true, algorithm });
    const wrong = (hash[0] === "0" ? "1" : "0") + hash.slice(1);
    expect((await verify({ signature: wrong })).body.valid).toBe(false);
  });

  it("memilih baris yang benar dari file checksum", async () => {
    const hash = hex(await crypto.subtle.digest("SHA-256", CONTENT));
    const other = "0".repeat(64);
    expect((await verify({ signature: `${other}  lain.zip\n${hash} *app.zip` })).body.valid).toBe(true);
    expect((await verify({ signature: `SHA256 (app.zip) = ${hash}` })).body.valid).toBe(true);
    // Hash yang benar tetapi milik nama file lain tidak boleh dianggap cocok.
    expect((await verify({ signature: `${hash}  lain.zip` })).status).toBe(422);
  });

  it("menolak format yang tidak dikenal dan file yang terlalu besar", async () => {
    expect((await verify({ signature: "halo" })).status).toBe(422);
    routes[CDN] = () => new Response("x", { headers: { "content-length": String(200 * 1024 * 1024) } });
    expect((await verify({ signature: "0".repeat(64) })).status).toBe(413);
  });
});

describe("checksum otomatis", () => {
  const PAGE = "https://github.com/a/b/releases/expanded_assets/v1";
  const asset = (name: string, hash?: string) =>
    `<a href="/a/b/releases/download/v1/${name}" rel="nofollow">${name}</a>${hash ? `<span>sha256:${hash}</span>` : ""}`;
  const find = async (url: string) =>
    (await get(`api/checksum?url=${encodeURIComponent(url)}`)).json<{ checksum: string | null; source?: string }>();
  const html = (...parts: string[]) => (routes[PAGE] = () => new Response(parts.join("\n")));

  it("mengambil hash milik file yang diminta", async () => {
    html(asset("app.zip.sig", "1".repeat(64)), asset("app.zip", "2".repeat(64)), asset("lain.zip", "3".repeat(64)));
    expect(await find(FILE)).toEqual({ checksum: "2".repeat(64), source: "github" });
  });

  it("tidak meminjam hash file lain, dan memakai file checksum kalau ada", async () => {
    html(asset("app.zip"), asset("lain.zip", "3".repeat(64)));
    expect(await find(FILE)).toEqual({ checksum: null });
    html(asset("app.zip"), asset("SHA256SUMS.asc"), asset("SHA256SUMS"));
    expect(await find(FILE)).toEqual({ checksum: "https://github.com/a/b/releases/download/v1/SHA256SUMS", source: "file" });
  });

  it("mengikuti link latest dan melewati link yang bukan release", async () => {
    html(asset("app.zip", "2".repeat(64)));
    const latest = "https://github.com/a/b/releases/latest/download/app.zip";
    routes[latest] = redirect(FILE);
    expect((await find(latest)).checksum).toBe("2".repeat(64));
    expect(await find("https://github.com/a/b/raw/main/x.sh")).toEqual({ checksum: null });
  });
});

describe("minisign", () => {
  async function sign(algorithm: "ED" | "Ed", keyId = "12345678") {
    const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const signWith = async (data: Uint8Array) =>
      new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, data));
    const raw = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
    const signature = await signWith(algorithm === "ED" ? blake2b(CONTENT, { dkLen: 64 }) : CONTENT);
    const global = await signWith(join(signature, bytes("file:app.zip")));
    return {
      key: b64(join(bytes("Ed"), bytes("12345678"), raw)),
      signature: [
        "untrusted comment: x",
        b64(join(bytes(algorithm), bytes(keyId), signature)),
        "trusted comment: file:app.zip",
        b64(global),
      ].join("\n"),
    };
  }

  it.each(["ED", "Ed"] as const)("mode %s", async (algorithm) => {
    const signed = await sign(algorithm);
    expect((await verify(signed)).body).toMatchObject({ valid: true, trustedComment: "file:app.zip" });
    // Bentuk yang dipakai Tauri.
    expect((await verify({ key: btoa(`untrusted comment: k\n${signed.key}`), signature: btoa(signed.signature) })).body.valid).toBe(true);
    routes[CDN] = () => new Response(chunked(CONTENT.slice(1)));
    expect((await verify(signed)).body.valid).toBe(false);
  });

  it("menolak trusted comment yang diubah, key lain, dan key kosong", async () => {
    const signed = await sign("ED");
    const edited = signed.signature.replace("trusted comment: file:app.zip", "trusted comment: file:evil.zip");
    expect((await verify({ ...signed, signature: edited })).body.valid).toBe(false);
    expect((await verify({ ...signed, key: (await sign("ED")).key })).body.valid).toBe(false);
    expect((await verify(await sign("ED", "87654321"))).body.valid).toBe(false);
    expect((await verify({ signature: signed.signature })).status).toBe(400);
  });
});

describe("PGP", () => {
  const generate = (options: object) =>
    openpgp.generateKey({ userIDs: [{ name: "Tes", email: "tes@example.com" }], format: "object", ...options } as any) as any;
  async function sign(signingKeys: any, format: "armored" | "binary" = "armored") {
    const message = await openpgp.createMessage({ binary: CONTENT });
    return openpgp.sign({ message, signingKeys, detached: true, format } as any) as any;
  }

  it.each([
    ["Ed25519", { type: "ecc" }],
    ["RSA", { type: "rsa", rsaBits: 2048 }],
    ["P-256", { type: "ecc", curve: "nistP256" }],
    ["v6", { type: "curve25519", config: { v6Keys: true } }],
  ])("%s", async (_, options) => {
    const { privateKey, publicKey } = await generate(options);
    const body = { signature: await sign(privateKey), key: publicKey.armor() };
    expect((await verify(body)).body).toMatchObject({
      valid: true,
      method: "pgp",
      signer: { fingerprint: publicKey.getFingerprint().toUpperCase(), userIDs: ["Tes <tes@example.com>"] },
    });
    routes[CDN] = () => new Response(chunked(CONTENT.slice(1)));
    expect((await verify(body)).body).toMatchObject({ valid: false, reason: "Signature tidak cocok dengan isi file." });
  });

  it("menerima link ke signature biner dan key username.gpg", async () => {
    const { privateKey, publicKey } = await generate({ type: "ecc" });
    const signature = await sign(privateKey, "binary");
    routes[`${FILE}.sig`] = () => new Response(signature);
    routes["https://github.com/a.gpg"] = () => new Response(publicKey.armor());
    expect((await verify({ signature: `${FILE}.sig`, key: "https://github.com/a.gpg" })).body.valid).toBe(true);
  });

  it("menolak key orang lain dan key yang sudah dicabut", async () => {
    const mine = await generate({ type: "ecc" });
    const other = await generate({ type: "ecc" });
    const signature = await sign(mine.privateKey);
    expect((await verify({ signature, key: other.publicKey.armor() })).body.valid).toBe(false);
    const revoked = await openpgp.revokeKey({ key: mine.privateKey, format: "object" } as any) as any;
    expect((await verify({ signature, key: revoked.publicKey.armor() })).body).toMatchObject({
      valid: false,
      reason: "Public key ini sudah dicabut pemiliknya.",
    });
  });

  it("memberi peringatan untuk key yang sudah kedaluwarsa", async () => {
    const date = new Date(Date.now() - 86_400_000);
    const { privateKey, publicKey } = await generate({ type: "ecc", date, keyExpirationTime: 3600 });
    const message = await openpgp.createMessage({ binary: CONTENT });
    const signature = (await openpgp.sign({ message, signingKeys: privateKey, detached: true, date })) as string;
    const { body } = await verify({ signature, key: publicKey.armor() });
    expect(body.valid).toBe(true);
    expect(body.warnings).toHaveLength(1);
  });
});
