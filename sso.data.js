// sso.data.js - skema tabel portal. Isi data dimuat dari backend oleh api.js.
var datasetVersi = "2026-12-28a";

var dataset = {
  pengguna: _T("nama|email|peran:option:pengguna,operator,admin|slug|bio:textarea|profil:option:Privat,Publik|email_publik|telepon|website|instagram|facebook|x|linkedin|youtube|tiktok|github|terima_pesan:option:Ya,Tidak|status:option:Aktif,Nonaktif|password", []),
  aplikasi: _T("kode|slug|nama|kategori:option:Akademik,Kantor,Layanan|url|uraian:textarea|pengguna_id:ref:pengguna|status:option:Aktif,Nonaktif", []),

  akses: _T("pengguna_id:ref:pengguna|aplikasi_id:ref:aplikasi|tgl:date|sampai:date|status:option:Diajukan,Aktif,Dicabut", []),
  log: _T("pengguna_id:ref:pengguna|aplikasi_id:ref:aplikasi|tgl:date|jam|hasil:option:Berhasil,Ditolak", []),

  pesan: _T("pengirim_id:ref:pengguna|penerima_id:ref:pengguna|nama|isi:textarea|tgl:date|jam|status:option:Belum dibaca,Dibaca", []),

  delegasi: _T("pengguna_id:ref:pengguna|izin:option:Pengguna,Aplikasi,Akses|sampai:date", [])
};
