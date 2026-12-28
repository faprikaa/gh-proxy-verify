# gh-proxy-verify

GitHub proxy di Cloudflare Workers. Tempel link GitHub, unduh lewat Worker, lalu pastikan filenya asli dengan checksum, PGP, atau minisign.

## Deploy cepat

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/faprikaa/gh-proxy-verify)

1. Klik tombol di atas, lalu login ke Cloudflare dan GitHub.
2. Biarkan pengaturannya apa adanya, lalu klik deploy.
3. Buka alamat `*.workers.dev` yang muncul.

Lewat terminal (butuh Node.js 22 ke atas):

```sh
git clone https://github.com/faprikaa/gh-proxy-verify
cd gh-proxy-verify
npm ci
npx wrangler login
npm run deploy
```

## Cara pakai

Buka halaman Worker dan tempel linknya, atau taruh link GitHub langsung di belakang alamat Worker:

```sh
curl -LO https://WORKER_KAMU/https://github.com/owner/repo/releases/download/v1.0/app.zip
git clone https://WORKER_KAMU/https://github.com/owner/repo
```

Yang didukung: file release, raw, blob, archive, gist raw, serta `git clone` dan `git fetch` untuk repo publik. Repo privat, `git push`, Git LFS, dan halaman web GitHub tidak didukung.

## Verifikasi

Untuk file release, checksum dicari dan dicek **otomatis** begitu link ditempel. Sumbernya SHA-256 yang dicatat GitHub, atau file seperti `SHA256SUMS` di release yang sama. Rilis lama kadang tidak punya keduanya.

Checksum otomatis membuktikan file tidak berubah dari yang ada di GitHub. Untuk memastikan siapa pembuatnya, pakai signature:

| Jenis | Isi kolom signature | Public key |
|---|---|---|
| Checksum | SHA-256, SHA-384, SHA-512, atau isi file `SHA256SUMS` | Tidak perlu |
| PGP | Detached signature `.asc` atau `.sig` | Wajib |
| minisign (termasuk Tauri) | Isi file `.minisig` | Wajib |

Signature dan public key bisa ditempel sebagai teks atau diisi link GitHub. Untuk PGP, `https://github.com/username.gpg` juga bisa dipakai kalau pemiliknya mengunggah key ke GitHub.

SSH signature, Sigstore/cosign, dan PGP clearsigned belum didukung.

### Cek di laptop sendiri

Halaman web juga menyiapkan perintah untuk **PowerShell, CMD, Linux, dan macOS**. Pilih terminalnya, salin, lalu tempel. Perintah itu mengunduh file ke folder sementara dan memeriksanya tanpa menjalankan file tersebut.

Checksum tidak butuh program tambahan. PGP butuh `gpg`, dan minisign butuh `minisign`.

### Yang perlu dipahami

- **Valid berarti cocok dengan key atau checksum yang kamu masukkan.** Ambil key dari situs resmi pembuatnya, bukan dari orang yang mengirim filenya.
- **Pemilik Worker bisa mengubah kodenya.** Kalau kamu memakai Worker milik orang lain, lakukan cek lokal.
- **Server memeriksa file saat tombol ditekan.** Bandingkan SHA-256 file yang kamu unduh dengan hasil server.

### API

```sh
curl https://WORKER_KAMU/api/verify \
  -H 'content-type: application/json' \
  -d '{"url":"https://github.com/...","signature":"...","key":"..."}'
```

`GET /api/checksum?url=...` mengembalikan checksum yang ditemukan otomatis.

Hasil pemeriksaan ada di field `valid`. Kalau pemeriksaan tidak bisa dilakukan, status HTTP-nya 4xx atau 5xx dan penjelasannya ada di `error`.

## Pengaturan

| Variabel | Default | Fungsi |
|---|---|---|
| `ALLOWED_OWNERS` | kosong | Batasi proxy ke owner tertentu, misalnya `cli,restic`. Kosong berarti semua repo publik. |
| `MAX_VERIFY_MB` | `100` | Ukuran file terbesar yang diverifikasi di server. |

Minisign mode lama (bukan prehashed) selalu dibatasi 32 MB karena seluruh file harus masuk memori.

## Batas Workers Free

Workers Free memberi 100.000 request per hari dan 10 ms CPU per request. Verifikasi harus menghitung hash seluruh file, jadi file besar bisa gagal di paket gratis, terutama dengan minisign. Pakai cek lokal atau Workers Paid untuk kasus itu.

Worker ini terbuka untuk siapa saja yang tahu alamatnya, dan pemakaian mereka menghabiskan kuotamu. Isi `ALLOWED_OWNERS` atau pasang Cloudflare Access kalau mau membatasinya.

## Keamanan

- Hanya link file dan git GitHub yang diterima, dan setiap redirect diperiksa.
- Cookie, `Authorization`, dan IP pengunjung tidak diteruskan ke GitHub.
- Halaman HTML `github.com` diblokir, supaya proxy tidak bisa dipakai untuk halaman login palsu.
- Worker tidak menyimpan link, signature, atau file.

## Pengembangan

```sh
npm ci
npm run dev
npm test
npm run typecheck
```

Lisensi MIT.
