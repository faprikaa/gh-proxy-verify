import { fetchGitHub, HttpError, resolveTarget, type Env } from "./github";
import { proxy } from "./proxy";
import { findChecksum } from "./release";
import { verify } from "./verify";

const PAGE_HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

const ASSETS = new Set(["/", "/app.js", "/checksum.js", "/commands.js", "/target.js", "/style.css", "/icon.svg"]);
const MAX_BODY = 256 * 1024;

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    const isApi = url.pathname.startsWith("/api/");
    try {
      if (ASSETS.has(url.pathname)) return await page(request, env);
      if (url.pathname === "/robots.txt") return new Response("User-agent: *\nDisallow: /\n");
      if (url.pathname === "/favicon.ico") return new Response(null, { status: 404 });
      if (url.pathname === "/api/verify") return await verifyEndpoint(request, env);
      if (url.pathname === "/api/checksum") {
        const target = resolveTarget(url.searchParams.get("url") ?? "", env);
        return Response.json(await findChecksum(target), { headers: { "cache-control": "no-store" } });
      }
      if (isApi) throw new HttpError(404, "Endpoint tidak ada.");
      return await proxy(request, resolveTarget(url.pathname.slice(1) + url.search, env));
    } catch (error) {
      const known = error instanceof HttpError;
      if (!known) console.error(error);
      const status = known ? error.status : 500;
      const message = known ? error.message : "Terjadi kesalahan di server.";
      return isApi
        ? Response.json({ error: message }, { status })
        : new Response(`${message}\n`, {
            status,
            headers: { "content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff" },
          });
    }
  },
} satisfies ExportedHandler<Env>;

async function page(request: Request, env: Env): Promise<Response> {
  const asset = await env.ASSETS.fetch(request);
  const response = new Response(asset.body, asset);
  for (const [name, value] of Object.entries(PAGE_HEADERS)) response.headers.set(name, value);
  return response;
}

async function verifyEndpoint(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") throw new HttpError(405, "Pakai method POST.");
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) {
    throw new HttpError(413, "Signature atau key terlalu besar.");
  }
  let body: Record<string, unknown>;
  try {
    body = await request.json();
  } catch {
    throw new HttpError(400, "Body harus berupa JSON.");
  }
  const text = (name: string) => (typeof body?.[name] === "string" ? (body[name] as string).trim() : "");

  const target = resolveTarget(text("url"), env);
  if (target.kind !== "file") throw new HttpError(400, "Yang bisa diverifikasi hanya link file.");
  if (!text("signature")) throw new HttpError(400, "Signature masih kosong.");

  const result = await verify({
    target,
    signature: await loadInput(text("signature"), "Signature", env),
    key: await loadInput(text("key"), "Public key", env),
    maxBytes: (Number(env.MAX_VERIFY_MB) || 100) * 1024 * 1024,
  });
  return Response.json(result, { headers: { "cache-control": "no-store" } });
}

/** Isi signature/key bisa ditempel langsung, atau berupa link GitHub ke filenya. */
async function loadInput(value: string, label: string, env: Env): Promise<Uint8Array> {
  if (!/^https?:\/\/\S+$/i.test(value)) return new TextEncoder().encode(value);
  const target = resolveTarget(value, env);
  if (target.kind !== "file" && target.kind !== "key") {
    throw new HttpError(400, `${label}: link harus menuju sebuah file.`);
  }
  const response = await fetchGitHub(target.url);
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.byteLength;
    if (size > MAX_BODY) throw new HttpError(413, `${label}: file di link itu terlalu besar.`);
    chunks.push(chunk);
  }
  return new Uint8Array(await new Blob(chunks).arrayBuffer());
}
