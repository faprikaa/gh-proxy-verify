import { fetchGitHub, HttpError, type Target } from "./github";

// Hanya header ini yang diteruskan. Cookie, Authorization, dan IP pengunjung tidak pernah ikut.
const REQUEST_HEADERS = [
  "accept",
  "content-encoding",
  "content-type",
  "git-protocol",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "range",
  "user-agent",
];

const RESPONSE_HEADERS = [
  "accept-ranges",
  "cache-control",
  "content-disposition",
  "content-length",
  "content-range",
  "content-type",
  "etag",
  "last-modified",
];

export async function proxy(request: Request, target: Target): Promise<Response> {
  if (target.kind === "repo") {
    throw new HttpError(400, "Ini link repo. Pakai dengan git clone, atau tempel link filenya.");
  }
  const isUploadPack = target.kind === "git" && target.url.endsWith("/git-upload-pack");
  const allowed = isUploadPack ? ["POST"] : ["GET", "HEAD"];
  if (!allowed.includes(request.method)) throw new HttpError(405, "Method tidak didukung.");

  const headers = new Headers();
  for (const name of REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  if (!headers.has("user-agent")) headers.set("user-agent", "gh-proxy-verify");

  const upstream = await fetchGitHub(target.url, {
    method: request.method,
    headers,
    body: isUploadPack ? request.body : undefined,
  });

  const response = new Response(upstream.body, { status: upstream.status });
  for (const name of RESPONSE_HEADERS) {
    const value = upstream.headers.get(name);
    if (value) response.headers.set(name, value);
  }
  // Runtime sudah membuka kompresi body, jadi ukuran versi terkompresi tidak berlaku lagi.
  if (upstream.headers.has("content-encoding")) response.headers.delete("content-length");
  response.headers.set("access-control-allow-origin", "*");
  response.headers.set("x-content-type-options", "nosniff");
  // Konten repo orang lain tidak boleh menjalankan script di domain proxy.
  response.headers.set("content-security-policy", "default-src 'none'; sandbox");
  return response;
}
