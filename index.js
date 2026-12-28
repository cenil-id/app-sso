/**
 * SSO API — satu Cloudflare Worker + D1 "sso". Output JSON. Skema: skema.sql
 * PUBLIK  : tanpa token.
 * PRIVATE : wajib header Authorization: Bearer <token>; peran diperiksa di tiap handler.
 */

// ════════════════════════════════════════════════════════════
// 1. UTILITAS, SESI, HAK AKSES
// ════════════════════════════════════════════════════════════

class Galat extends Error {
  constructor(status, pesan) { super(pesan); this.status = status; }
}
const gagal = (status, pesan) => { throw new Galat(status, pesan); };

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
const ok = (data, meta = {}, status = 200) => json({ ok: true, data, ...meta }, status);

const kini = () => Math.floor(Date.now() / 1000);
const hariIni = () => new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10); // WIB

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const acak = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

async function isiJson(request) {
  const b = await request.json().catch(() => null);
  if (!b || typeof b !== "object" || Array.isArray(b)) gagal(400, "Body harus objek JSON");
  return b;
}

/** Ambil sesi dari Bearer token. Hanya sesi portal, kecuali { klien: true }. */
async function sesi(request, env, { klien = false } = {}) {
  const h = request.headers.get("Authorization") || "";
  if (!h.startsWith("Bearer ")) gagal(401, "Unauthorized");
  const hash = await sha256(h.slice(7));
  const u = await env.DB.prepare(
    `SELECT p.id, p.nama, p.email, p.peran, p.slug, s.aplikasi_id, s.token_hash
       FROM sesi s JOIN pengguna p ON p.id = s.pengguna_id
      WHERE s.token_hash = ? AND s.kedaluwarsa > ? AND p.status = 'Aktif'`
  ).bind(hash, kini()).first();
  if (!u) gagal(401, "Unauthorized");
  if (u.aplikasi_id && !klien) gagal(403, "Token aplikasi tidak boleh dipakai di sini");
  return u;
}

/** Admin selalu boleh; operator hanya bila delegasinya masih berlaku. */
async function punyaIzin(env, user, izin) {
  if (user.peran === "admin") return true;
  if (user.peran !== "operator") return false;
  return !!(await env.DB.prepare(
    "SELECT 1 FROM delegasi WHERE pengguna_id = ? AND izin = ? AND sampai >= ?"
  ).bind(user.id, izin, hariIni()).first());
}

/** Aplikasi Aktif, dan pengguna admin atau punya akses Aktif yang masih berlaku. */
async function bolehBuka(env, user, app) {
  if (!app || app.status !== "Aktif") return false;
  if (user.peran === "admin") return true;
  const hari = hariIni();
  return !!(await env.DB.prepare(
    `SELECT 1 FROM akses WHERE pengguna_id = ? AND aplikasi_id = ? AND status = 'Aktif'
        AND tgl <= ? AND (sampai = '' OR sampai >= ?)`
  ).bind(user.id, app.id, hari, hari).first());
}

// ════════════════════════════════════════════════════════════
// 2. VALIDASI & QUERY
// ════════════════════════════════════════════════════════════

/** Saring body menurut aturan { kolom: fn(nilai) -> boolean }. Kolom lain ditolak. */
function saring(body, aturan, wajib = []) {
  const out = {};
  for (const [k, v] of Object.entries(body)) {
    if (!Object.hasOwn(aturan, k)) gagal(400, `Kolom '${k}' tidak dikenal`);
    if (!aturan[k](v)) gagal(400, `Nilai '${k}' tidak valid`);
    out[k] = v;
  }
  for (const k of wajib) if (out[k] === undefined || out[k] === "") gagal(400, `'${k}' wajib diisi`);
  return out;
}

const teks = (max = 200) => (v) => typeof v === "string" && v.length <= max;
const pilihan = (...p) => (v) => p.includes(v);
const idAngka = (v) => Number.isInteger(v) && v > 0;
const tanggal = (v) =>
  typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) && new Date(v + "T00:00:00Z").toJSON()?.startsWith(v) === true;

/** GET daftar dengan ?page=&limit= (maks 100). where & params berasal dari kode. */
async function daftar(request, env, { dari, kolom = "*", where = "1=1", params = [], urut = "id DESC" }) {
  const q = new URL(request.url).searchParams;
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(q.get("limit"), 10) || 20));
  const { results } = await env.DB.prepare(
    `SELECT ${kolom} FROM ${dari} WHERE ${where} ORDER BY ${urut} LIMIT ? OFFSET ?`
  ).bind(...params, limit, (page - 1) * limit).all();
  const total = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${dari} WHERE ${where}`).bind(...params).first("n");
  return ok(results, { total, page, limit });
}

async function tambah(env, tabel, data) {
  const k = Object.keys(data);
  const r = await env.DB.prepare(`INSERT INTO ${tabel} (${k.join(",")}) VALUES (${k.map(() => "?").join(",")})`)
    .bind(...Object.values(data)).run();
  return r.meta.last_row_id;
}

async function ubah(env, tabel, id, data) {
  const k = Object.keys(data);
  if (!k.length) gagal(400, "Tidak ada yang diubah");
  const r = await env.DB.prepare(`UPDATE ${tabel} SET ${k.map((c) => c + " = ?").join(",")} WHERE id = ?`)
    .bind(...Object.values(data), id).run();
  if (!r.meta.changes) gagal(404, "Not found");
}

async function hapus(env, tabel, id) {
  const r = await env.DB.prepare(`DELETE FROM ${tabel} WHERE id = ?`).bind(id).run();
  if (!r.meta.changes) gagal(404, "Not found");
}

// ════════════════════════════════════════════════════════════
// 3. KATA SANDI
// ════════════════════════════════════════════════════════════

const ITERASI = 100000;
const dariB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function turunkan(sandi, salt, iterasi) {
  const kunci = await crypto.subtle.importKey("raw", new TextEncoder().encode(sandi), "PBKDF2", false, ["deriveBits"]);
  return b64url(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iterasi }, kunci, 256));
}

async function hashSandi(sandi) {
  if (typeof sandi !== "string" || sandi.length < 8 || sandi.length > 128) gagal(400, "Sandi harus 8-128 karakter");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${ITERASI}$${b64url(salt)}$${await turunkan(sandi, salt, ITERASI)}`;
}

async function cocokSandi(sandi, tersimpan) {
  const [, iterasi, salt, hash] = tersimpan.split("$");
  const h = await turunkan(sandi, dariB64(salt), Number(iterasi));
  let beda = h.length ^ hash.length;
  for (let i = 0; i < h.length; i++) beda |= h.charCodeAt(i) ^ hash.charCodeAt(i);
  return beda === 0;
}

// ════════════════════════════════════════════════════════════
// 4. AUTH & SSO
// ════════════════════════════════════════════════════════════

const UMUR_PORTAL = 8 * 3600;
const UMUR_KLIEN = 3600;
const UMUR_KODE = 60;
const MAKS_GAGAL = 5;
const JENDELA = 900;
// hash tiruan: waktu respons sama walau email tidak terdaftar
const TIRUAN = "pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async function buatSesi(env, penggunaId, umur, aplikasiId = null, induk = null) {
  const token = acak();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sesi WHERE kedaluwarsa <= ?").bind(kini()),
    env.DB.prepare("INSERT INTO sesi (token_hash, pengguna_id, aplikasi_id, induk, kedaluwarsa) VALUES (?,?,?,?,?)")
      .bind(await sha256(token), penggunaId, aplikasiId, induk, kini() + umur),
  ]);
  return { token, tipe: "Bearer", berlaku: umur };
}

async function login(request, env) {
  const { email, password } = await isiJson(request);
  if (typeof email !== "string" || typeof password !== "string" || password.length > 128) gagal(400, "email dan password wajib diisi");

  const kunci = `${email.toLowerCase()}|${request.headers.get("CF-Connecting-IP") || "-"}`;
  await env.DB.prepare("DELETE FROM percobaan_login WHERE waktu <= ?").bind(kini() - JENDELA).run();
  // catat dulu, baru hitung: permintaan serentak tidak bisa melewati batas
  await env.DB.prepare("INSERT INTO percobaan_login (kunci, waktu) VALUES (?,?)").bind(kunci, kini()).run();
  const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM percobaan_login WHERE kunci = ?").bind(kunci).first("n");
  if (n > MAKS_GAGAL) gagal(429, "Terlalu banyak percobaan, coba lagi 15 menit lagi");

  const u = await env.DB.prepare("SELECT id, nama, email, peran, status, sandi FROM pengguna WHERE email = ?").bind(email).first();
  const benar = await cocokSandi(password, u?.sandi || TIRUAN);
  if (!u || !benar || u.status !== "Aktif") gagal(401, "Email atau sandi salah");

  await env.DB.prepare("DELETE FROM percobaan_login WHERE kunci = ?").bind(kunci).run();
  const s = await buatSesi(env, u.id, UMUR_PORTAL);
  return ok({ ...s, pengguna: { id: u.id, nama: u.nama, email: u.email, peran: u.peran } });
}

async function logout(request, env, u) {
  // token aplikasi: akhiri seluruh sesi portalnya juga (single logout); anak sesi ikut terhapus
  await env.DB.prepare(
    "DELETE FROM sesi WHERE token_hash = COALESCE((SELECT induk FROM sesi WHERE token_hash = ?1), ?1)"
  ).bind(u.token_hash).run();
  return ok({ keluar: true });
}

async function gantiSandi(request, env, u) {
  const { lama, baru } = await isiJson(request);
  const row = await env.DB.prepare("SELECT sandi FROM pengguna WHERE id = ?").bind(u.id).first();
  if (typeof lama !== "string" || !(await cocokSandi(lama, row.sandi))) gagal(400, "Sandi lama salah");
  await env.DB.batch([
    env.DB.prepare("UPDATE pengguna SET sandi = ? WHERE id = ?").bind(await hashSandi(baru), u.id),
    env.DB.prepare("DELETE FROM sesi WHERE pengguna_id = ? AND token_hash <> ?").bind(u.id, u.token_hash),
  ]);
  return ok({ diubah: true });
}

/** Portal (sso.donat.id) meminta kode sekali pakai untuk aplikasi klien. */
async function otorisasi(request, env, u) {
  const { klien, state, challenge } = await isiJson(request);
  if (typeof klien !== "string" || !/^[a-f0-9]{32}$/.test(state || "")) gagal(400, "klien dan state (32 hex) wajib diisi");
  if (challenge !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(challenge)) gagal(400, "challenge tidak valid");

  const app = await env.DB.prepare("SELECT id, url, status FROM aplikasi WHERE slug = ?").bind(klien).first();
  if (!app) gagal(404, "Aplikasi tidak terdaftar");
  const boleh = await bolehBuka(env, u, app);
  await env.DB.prepare("INSERT INTO log (pengguna_id, aplikasi_id, hasil) VALUES (?,?,?)")
    .bind(u.id, app.id, boleh ? "Berhasil" : "Ditolak").run();
  if (!boleh) gagal(403, "Belum punya akses aktif ke aplikasi ini");

  const kode = acak();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM kode_sso WHERE kedaluwarsa <= ?").bind(kini()),
    env.DB.prepare("INSERT INTO kode_sso (kode_hash, sesi_hash, aplikasi_id, challenge, kedaluwarsa) VALUES (?,?,?,?,?)")
      .bind(await sha256(kode), u.token_hash, app.id, challenge ?? null, kini() + UMUR_KODE),
  ]);
  // tujuan hanya dari tabel aplikasi, tidak pernah dari permintaan
  return ok({ kode, state, redirect: `${app.url}?auth/sso/1#sso=${kode}&state=${state}` });
}

/** Aplikasi klien menukar kode menjadi token. */
async function tukar(request, env) {
  const { klien, kode, verifier } = await isiJson(request);
  if (typeof klien !== "string" || typeof kode !== "string") gagal(400, "klien dan kode wajib diisi");
  const app = await env.DB.prepare("SELECT id, kode, url, status FROM aplikasi WHERE slug = ?").bind(klien).first();
  const origin = request.headers.get("Origin");
  if (!app || (origin && origin !== new URL(app.url).origin)) gagal(400, "Kode tidak berlaku");

  // DELETE ... RETURNING: kode pasti hanya terpakai sekali
  const k = await env.DB.prepare(
    "DELETE FROM kode_sso WHERE kode_hash = ? AND aplikasi_id = ? AND kedaluwarsa > ? RETURNING sesi_hash, challenge"
  ).bind(await sha256(kode), app.id, kini()).first();
  if (!k) gagal(400, "Kode tidak berlaku");
  if (k.challenge && (typeof verifier !== "string" || (await sha256(verifier)) !== k.challenge)) gagal(400, "Kode tidak berlaku");

  const u = await env.DB.prepare(
    `SELECT p.id, p.nama, p.email, p.peran FROM sesi s JOIN pengguna p ON p.id = s.pengguna_id
      WHERE s.token_hash = ? AND s.kedaluwarsa > ? AND p.status = 'Aktif'`
  ).bind(k.sesi_hash, kini()).first();
  if (!u || !(await bolehBuka(env, u, app))) gagal(403, "Akses ditolak");

  const s = await buatSesi(env, u.id, UMUR_KLIEN, app.id, k.sesi_hash);
  return ok({ ...s, aplikasi: app.kode, pengguna: { id: u.id, nama: u.nama, email: u.email } });
}

/** Aplikasi klien (browser atau backend) memverifikasi token. */
async function userinfo(request, env, u) {
  let aplikasi = null;
  if (u.aplikasi_id) {
    const app = await env.DB.prepare("SELECT id, kode, status FROM aplikasi WHERE id = ?").bind(u.aplikasi_id).first();
    if (!(await bolehBuka(env, u, app))) gagal(403, "Akses sudah dicabut atau berakhir");
    aplikasi = app.kode;
  }
  return ok({ id: u.id, nama: u.nama, email: u.email, peran: u.peran, aplikasi });
}

// ════════════════════════════════════════════════════════════
// 5. PENGGUNA, DELEGASI, PESAN
// ════════════════════════════════════════════════════════════

const KONTAK = ["email_publik", "telepon", "website", "instagram", "facebook", "x", "linkedin", "youtube", "tiktok", "github"];
const PROFIL = {
  nama: (v) => teks(100)(v) && v.trim() !== "",
  slug: (v) => typeof v === "string" && /^[a-z0-9-]{3,50}$/.test(v),
  bio: teks(1000),
  profil: pilihan("Privat", "Publik"),
  terima_pesan: pilihan("Ya", "Tidak"),
  ...Object.fromEntries(KONTAK.map((k) => [k, teks(200)])),
};
const AKUN = {
  ...PROFIL,
  email: (v) => teks(200)(v) && /^[^\s@|]+@[^\s@|]+\.[^\s@|]+$/.test(v),
  peran: pilihan("pengguna", "operator", "admin"),
  status: pilihan("Aktif", "Nonaktif"),
  password: teks(128),
};
const KOLOM = ["id", "nama", "email", "peran", "status", "slug", "bio", "profil", "terima_pesan", ...KONTAK, "dibuat"].join(",");

async function kelolaAkun(env, u) {
  if (!(await punyaIzin(env, u, "Pengguna"))) gagal(403, "Tidak diizinkan");
  return u;
}

// operator (delegasi) hanya boleh menyentuh akun berperan 'pengguna'
async function target(env, user, id) {
  const t = await env.DB.prepare(`SELECT ${KOLOM} FROM pengguna WHERE id = ?`).bind(id).first();
  if (!t) gagal(404, "Not found");
  if (user.peran !== "admin" && t.peran !== "pengguna") gagal(403, "Tidak diizinkan");
  return t;
}

async function olah(user, body) {
  if (user.peran !== "admin" && body.peran && body.peran !== "pengguna") gagal(403, "Hanya admin yang boleh memberi peran itu");
  const { password, ...data } = body;
  if (password !== undefined) data.sandi = await hashSandi(password);
  return data;
}

const list = async (request, env, u) => {
  await kelolaAkun(env, u);
  return daftar(request, env, { dari: "pengguna", kolom: KOLOM, where: u.peran === "admin" ? "1=1" : "peran = 'pengguna'" });
};
const detail = async (request, env, u, { id }) => ok(await target(env, await kelolaAkun(env, u), id));

const buat = async (request, env, u) => {
  await kelolaAkun(env, u);
  const body = saring(await isiJson(request), AKUN, ["nama", "email", "password"]);
  return ok({ id: await tambah(env, "pengguna", await olah(u, body)) }, {}, 201);
};

const edit = async (request, env, u, { id }) => {
  await kelolaAkun(env, u);
  await target(env, u, id);
  const body = saring(await isiJson(request), AKUN);
  if (Number(id) === u.id && (body.peran || body.status)) gagal(400, "Tidak bisa mengubah peran/status akun sendiri");
  const data = await olah(u, body);
  await ubah(env, "pengguna", id, data);
  // sandi diganti atau akun dimatikan: putuskan semua sesinya
  if (data.sandi || data.status === "Nonaktif") await env.DB.prepare("DELETE FROM sesi WHERE pengguna_id = ?").bind(id).run();
  return ok({ diubah: true });
};

const buang = async (request, env, u, { id }) => {
  await kelolaAkun(env, u);
  await target(env, u, id);
  if (Number(id) === u.id) gagal(400, "Tidak bisa menghapus akun sendiri");
  await hapus(env, "pengguna", id);
  return ok({ dihapus: true });
};

const profilSaya = async (request, env, u) => {
  const p = await env.DB.prepare(`SELECT ${KOLOM} FROM pengguna WHERE id = ?`).bind(u.id).first();
  const { results } = await env.DB.prepare("SELECT izin, sampai FROM delegasi WHERE pengguna_id = ? AND sampai >= ?")
    .bind(u.id, hariIni()).all();
  return ok({ ...p, delegasi: u.peran === "operator" ? results : [] });
};

const profilUbah = async (request, env, u) => {
  await ubah(env, "pengguna", u.id, saring(await isiJson(request), PROFIL));
  return ok({ diubah: true });
};

const publik = async (request, env, { slug }) => {
  const p = await env.DB.prepare(
    `SELECT nama, slug, bio, terima_pesan, ${KONTAK.join(",")} FROM pengguna
      WHERE slug = ? AND profil = 'Publik' AND status = 'Aktif'`
  ).bind(slug).first();
  if (!p) gagal(404, "Profil tidak ditemukan");
  return ok(p);
};

// ── Delegasi: hanya admin ──
const DELEGASI = { pengguna_id: idAngka, izin: pilihan("Pengguna", "Aplikasi", "Akses"), sampai: tanggal };
async function admin(env, u) {
  if (u.peran !== "admin") gagal(403, "Tidak diizinkan");
  return u;
}
const delegasiList = async (request, env, u) => {
  await admin(env, u);
  return daftar(request, env, { dari: "delegasi" });
};
const delegasiBuat = async (request, env, u) => {
  await admin(env, u);
  const d = saring(await isiJson(request), DELEGASI, ["pengguna_id", "izin", "sampai"]);
  const op = await env.DB.prepare("SELECT 1 FROM pengguna WHERE id = ? AND peran = 'operator'").bind(d.pengguna_id).first();
  if (!op) gagal(400, "Delegasi hanya untuk operator");
  return ok({ id: await tambah(env, "delegasi", d) }, {}, 201);
};
const delegasiEdit = async (request, env, u, { id }) => {
  await admin(env, u);
  const d = saring(await isiJson(request), { izin: DELEGASI.izin, sampai: DELEGASI.sampai });
  await ubah(env, "delegasi", id, d);
  return ok({ diubah: true });
};
const delegasiHapus = async (request, env, u, { id }) => {
  await admin(env, u);
  await hapus(env, "delegasi", id);
  return ok({ dihapus: true });
};

// ── Pesan ──
const pesanList = async (request, env, u) => {
  const keluar = new URL(request.url).searchParams.get("kotak") === "keluar";
  return daftar(request, env, {
    dari: "pesan m JOIN pengguna a ON a.id = m.pengirim_id JOIN pengguna b ON b.id = m.penerima_id",
    kolom: "m.*, a.nama AS pengirim, b.nama AS penerima",
    where: keluar ? "m.pengirim_id = ?" : "m.penerima_id = ?",
    params: [u.id],
    urut: "m.id DESC",
  });
};
/** Daftar penerima: admin/operator melihat semua akun aktif; pengguna biasa hanya pengelola dan profil publik. */
const pesanPenerima = async (request, env, u) =>
  daftar(request, env, {
    dari: "pengguna", kolom: "id, nama, peran, terima_pesan", urut: "nama",
    where: "status = 'Aktif' AND id <> ?" + (u.peran === "pengguna" ? " AND terima_pesan = 'Ya' AND (peran <> 'pengguna' OR profil = 'Publik')" : ""),
    params: [u.id],
  });
const pesanKirim = async (request, env, u) => {
  const d = saring(await isiJson(request), { penerima_id: idAngka, penerima_slug: PROFIL.slug, nama: teks(150), isi: teks(5000) }, ["nama", "isi"]);
  const ke = await env.DB.prepare(
    `SELECT id, terima_pesan, peran FROM pengguna WHERE ${d.penerima_id ? "id" : "slug"} = ? AND status = 'Aktif'`
  ).bind(d.penerima_id ?? d.penerima_slug ?? "").first();
  if (!ke) gagal(404, "Penerima tidak ditemukan");
  if (ke.terima_pesan !== "Ya" && u.peran === "pengguna") gagal(403, "Penerima tidak menerima pesan");
  const id = await tambah(env, "pesan", { pengirim_id: u.id, penerima_id: ke.id, nama: d.nama, isi: d.isi });
  return ok({ id }, {}, 201);
};
const pesanDibaca = async (request, env, u, { id }) => {
  const r = await env.DB.prepare("UPDATE pesan SET status = 'Dibaca' WHERE id = ? AND penerima_id = ?").bind(id, u.id).run();
  if (!r.meta.changes) gagal(404, "Not found");
  return ok({ diubah: true });
};

// ════════════════════════════════════════════════════════════
// 6. APLIKASI, AKSES, LOG
// ════════════════════════════════════════════════════════════

const urlAman = (v) => {
  if (!teks(300)(v)) return false;
  try {
    const u = new URL(v);
    return !u.search && !u.hash && !u.username && (u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "localhost"));
  } catch { return false; }
};
const APLIKASI = {
  kode: (v) => typeof v === "string" && /^[A-Z0-9_-]{2,20}$/.test(v),
  slug: (v) => v === null || (typeof v === "string" && /^[a-z0-9-]{2,50}$/.test(v)),
  nama: (v) => teks(100)(v) && v.trim() !== "",
  kategori: pilihan("Akademik", "Kantor", "Layanan"),
  url: urlAman,
  uraian: teks(1000),
  pengguna_id: (v) => v === null || idAngka(v),
  status: pilihan("Aktif", "Nonaktif"),
};
const AKSES = {
  pengguna_id: idAngka,
  aplikasi_id: idAngka,
  tgl: tanggal,
  sampai: (v) => v === "" || tanggal(v),
  status: pilihan("Diajukan", "Aktif", "Dicabut"),
};

async function kelolaApp(env, u, izin) {
  if (!(await punyaIzin(env, u, izin))) gagal(403, "Tidak diizinkan");
  return u;
}

/** Aplikasi yang bisa dibuka pengguna ini. */
const portal = async (request, env, u) => {
  const hari = hariIni();
  const kolom = "a.id, a.kode, a.slug, a.nama, a.kategori, a.url, a.uraian";
  return daftar(request, env, {
    dari: "aplikasi a",
    kolom,
    where: u.peran === "admin"
      ? "a.status = 'Aktif'"
      : `a.status = 'Aktif' AND EXISTS (SELECT 1 FROM akses k WHERE k.aplikasi_id = a.id AND k.pengguna_id = ?
           AND k.status = 'Aktif' AND k.tgl <= ? AND (k.sampai = '' OR k.sampai >= ?))`,
    params: u.peran === "admin" ? [] : [u.id, hari, hari],
    urut: "a.nama",
  });
};

const appList = async (request, env, u) => {
  await kelolaApp(env, u, "Aplikasi");
  return daftar(request, env, {
    dari: "aplikasi a",
    kolom: "a.*, (SELECT COUNT(*) FROM akses k WHERE k.aplikasi_id = a.id) AS n_akses",
    urut: "a.id",
  });
};
const appDetail = async (request, env, u, { id }) => {
  await kelolaApp(env, u, "Aplikasi");
  const row = await env.DB.prepare("SELECT * FROM aplikasi WHERE id = ?").bind(id).first();
  return row ? ok(row) : gagal(404, "Not found");
};
const appBuat = async (request, env, u) => {
  await kelolaApp(env, u, "Aplikasi");
  const d = saring(await isiJson(request), APLIKASI, ["kode", "nama", "url"]);
  return ok({ id: await tambah(env, "aplikasi", d) }, {}, 201);
};
const appEdit = async (request, env, u, { id }) => {
  await kelolaApp(env, u, "Aplikasi");
  await ubah(env, "aplikasi", id, saring(await isiJson(request), APLIKASI));
  return ok({ diubah: true });
};
const appHapus = async (request, env, u, { id }) => {
  await kelolaApp(env, u, "Aplikasi");
  await hapus(env, "aplikasi", id);
  return ok({ dihapus: true });
};

// pengelola: semua; operator: miliknya + aplikasi yang ia pegang; pengguna: miliknya
async function cakupan(env, u, alias) {
  if (await punyaIzin(env, u, "Akses")) return { where: "1=1", params: [] };
  if (u.peran === "operator")
    return {
      where: `(${alias}.pengguna_id = ? OR ${alias}.aplikasi_id IN (SELECT id FROM aplikasi WHERE pengguna_id = ?))`,
      params: [u.id, u.id],
    };
  return { where: `${alias}.pengguna_id = ?`, params: [u.id] };
}
const GABUNG = "JOIN aplikasi a ON a.id = t.aplikasi_id LEFT JOIN pengguna p ON p.id = t.pengguna_id";

const aksesList = async (request, env, u) => {
  return daftar(request, env, {
    dari: `akses t ${GABUNG}`, kolom: "t.*, p.nama AS pengguna, a.nama AS aplikasi, a.kode, a.pengguna_id AS pemilik_id",
    ...(await cakupan(env, u, "t")), urut: "t.id DESC",
  });
};
const aksesAjukan = async (request, env, u) => {
  const { aplikasi_id } = saring(await isiJson(request), { aplikasi_id: idAngka }, ["aplikasi_id"]);
  if (!(await env.DB.prepare("SELECT 1 FROM aplikasi WHERE id = ? AND status = 'Aktif'").bind(aplikasi_id).first()))
    gagal(404, "Aplikasi tidak ditemukan");
  // boleh mengajukan ulang bila dicabut atau sudah lewat masa berlaku
  const r = await env.DB.prepare(
    `INSERT INTO akses (pengguna_id, aplikasi_id) VALUES (?,?)
     ON CONFLICT (pengguna_id, aplikasi_id) DO UPDATE SET status = 'Diajukan', tgl = excluded.tgl, sampai = ''
     WHERE akses.status = 'Dicabut' OR (akses.sampai <> '' AND akses.sampai < ?)`
  ).bind(u.id, aplikasi_id, hariIni()).run();
  if (!r.meta.changes) gagal(409, "Akses sudah aktif atau sedang diajukan");
  return ok({ diajukan: true }, {}, 201);
};
const aksesBuat = async (request, env, u) => {
  await kelolaApp(env, u, "Akses");
  const d = saring(await isiJson(request), AKSES, ["pengguna_id", "aplikasi_id"]);
  return ok({ id: await tambah(env, "akses", d) }, {}, 201);
};
const aksesEdit = async (request, env, u, { id }) => {
  await kelolaApp(env, u, "Akses");
  const { tgl, sampai, status } = AKSES;
  await ubah(env, "akses", id, saring(await isiJson(request), { tgl, sampai, status }));
  return ok({ diubah: true });
};
const aksesHapus = async (request, env, u, { id }) => {
  await kelolaApp(env, u, "Akses");
  await hapus(env, "akses", id);
  return ok({ dihapus: true });
};

const logList = async (request, env, u) => {
  return daftar(request, env, {
    dari: "log t LEFT JOIN aplikasi a ON a.id = t.aplikasi_id LEFT JOIN pengguna p ON p.id = t.pengguna_id",
    kolom: "t.*, p.nama AS pengguna, a.nama AS aplikasi, a.kode, a.pengguna_id AS pemilik_id",
    ...(await cakupan(env, u, "t")), urut: "t.id DESC",
  });
};

// ════════════════════════════════════════════════════════════
// 7. ROUTER: PUBLIK & PRIVATE
// ════════════════════════════════════════════════════════════

// PUBLIK: tanpa token
const PUBLIK = [
  ["GET",  "/",             () => ok({ layanan: "sso-api" })],
  ["POST", "/auth/login",   login],
  ["POST", "/sso/tukar",    tukar],        // dijaga kode sekali pakai
  ["GET",  "/publik/:slug", publik],
];

// PRIVATE: wajib token. APP = token aplikasi klien juga boleh.
const APP = { klien: true };
const PRIVAT = [
  ["POST",   "/auth/logout",       logout, APP],
  ["GET",    "/sso/userinfo",      userinfo, APP],
  ["PUT",    "/auth/sandi",        gantiSandi],
  ["POST",   "/sso/otorisasi",     otorisasi],
  ["GET",    "/profil",            profilSaya],
  ["PUT",    "/profil",            profilUbah],
  ["GET",    "/portal",            portal],
  ["GET",    "/pesan",             pesanList],
  ["GET",    "/pesan/penerima",    pesanPenerima],
  ["POST",   "/pesan",             pesanKirim],
  ["PUT",    "/pesan/:id/dibaca",  pesanDibaca],
  ["GET",    "/log",               logList],
  ["GET",    "/akses",             aksesList],
  ["POST",   "/akses/ajukan",      aksesAjukan],
  // admin / operator dengan delegasi
  ["POST",   "/akses",             aksesBuat],
  ["PUT",    "/akses/:id",         aksesEdit],
  ["DELETE", "/akses/:id",         aksesHapus],
  ["GET",    "/pengguna",          list],
  ["POST",   "/pengguna",          buat],
  ["GET",    "/pengguna/:id",      detail],
  ["PUT",    "/pengguna/:id",      edit],
  ["DELETE", "/pengguna/:id",      buang],
  ["GET",    "/aplikasi",          appList],
  ["POST",   "/aplikasi",          appBuat],
  ["GET",    "/aplikasi/:id",      appDetail],
  ["PUT",    "/aplikasi/:id",      appEdit],
  ["DELETE", "/aplikasi/:id",      appHapus],
  // admin saja
  ["GET",    "/delegasi",          delegasiList],
  ["POST",   "/delegasi",          delegasiBuat],
  ["PUT",    "/delegasi/:id",      delegasiEdit],
  ["DELETE", "/delegasi/:id",      delegasiHapus],
];

function cocok(pola, path) {
  return path.match(new RegExp("^" + pola.replace(/:(\w+)/g, "(?<$1>[^/]+)") + "$"));
}

async function rute(request, env) {
  const path = new URL(request.url).pathname.replace(/\/+$/, "") || "/";
  let adaPath = false;
  for (const [daftarRute, perluToken] of [[PUBLIK, false], [PRIVAT, true]]) {
    for (const [metode, pola, handler, opsi] of daftarRute) {
      const m = cocok(pola, path);
      if (!m) continue;
      adaPath = true;
      if (metode !== request.method) continue;
      if (!perluToken) return handler(request, env, m.groups || {});
      return handler(request, env, await sesi(request, env, opsi), m.groups || {});
    }
  }
  gagal(adaPath ? 405 : 404, adaPath ? "Method not allowed" : "Endpoint tidak ditemukan");
}

function galat(e) {
  if (e instanceof Galat) return json({ ok: false, error: e.message }, e.status);
  const s = String(e?.message || e);
  if (s.includes("UNIQUE constraint")) return json({ ok: false, error: "Data sudah ada" }, 409);
  if (s.includes("constraint failed")) return json({ ok: false, error: "Data tidak valid" }, 400);
  console.error(e);
  return json({ ok: false, error: "Internal server error" }, 500);
}

function cors(request, env) {
  const origin = request.headers.get("Origin");
  const diizinkan = (env.ORIGIN_DIIZINKAN || "").split(",").map((s) => s.trim());
  if (!origin || !diizinkan.includes(origin)) return { Vary: "Origin" };
  return {
    Vary: "Origin",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(request, env) });
    const res = await rute(request, env).catch(galat);
    for (const [k, v] of Object.entries(cors(request, env))) res.headers.set(k, v);
    return res;
  },
};
