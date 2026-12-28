/* api.js - menghubungkan DonatJS SSO dengan backend (Cloudflare Worker sso-api).
   Portal (appSso.klien): login, data, dan penyimpanan lewat API; tidak ada lagi data di localStorage selain token.
   Klien  (appSso.server, mis. akademi/niaga): hanya menukar kode SSO dengan token.
   Muat SETELAH semua skrip kit. */
(function () {
    var API = window.SSO_API || 'https://sso-api.GANTI-SUBDOMAIN.workers.dev';
    var S = auth.sso;

    function token() { try { return localStorage.getItem('sso.token') || ''; } catch (e) { return ''; } }
    function simpanToken(t) { try { if (t) { localStorage.setItem('sso.token', t); } else { localStorage.removeItem('sso.token'); } } catch (e) {} }

    function api(metode, path, body) {
        var h = { 'Content-Type': 'application/json' };
        if (token()) { h.Authorization = 'Bearer ' + token(); }
        return fetch(API + path, { method: metode, headers: h, body: body ? JSON.stringify(body) : undefined })
            .catch(function () { throw new Error('Server tidak dapat dihubungi'); })
            .then(function (r) {
                return r.json().then(function (j) {
                    if (j.ok) { return j; }
                    var e = new Error(j.error || 'Gagal'); e.status = r.status; throw e;
                });
            });
    }

    /* ================= KLIEN: tukar kode SSO ================= */
    if (window.appSso && appSso.server) {
        var h = /^#sso=([A-Za-z0-9_-]{43})&state=([a-f0-9]{32})$/.exec(location.hash);
        if (h) { history.replaceState(null, '', location.pathname + location.search); }
        S.terima = function () {
            if (auth.session()) { return navigate(auth.rute.setelah); }
            var state = S.ingat(S.STATE); S.ingat(S.STATE, null);
            var kode = h && h[2] === state ? h[1] : ''; h = null;
            if (!kode) { return S.gagal('Permintaan login tidak cocok.'); }
            auth.shell('Masuk', 'Memeriksa akun...', '');
            api('POST', '/sso/tukar', { klien: appSso.slug, kode: kode }).then(function (r) {
                var o = r.data.pengguna, email = o.email.toLowerCase();
                var baris = ui.baris(appAkses.tb).filter(function (x) { return String(x[appAkses.email]).toLowerCase() === email; })[0];
                if (baris && baris.status === 'Nonaktif') { return S.gagal('Akun ini dinonaktifkan.'); }
                if (baris && (appSso.peranDitolak || []).indexOf(baris[appAkses.peran]) >= 0) { return S.gagal('Peran ini harus memakai login lokal.'); }
                auth.buatPengguna(o.nama, email, function () {
                    auth.db.set('auth_session', { email: email, name: o.nama, at: Date.now() });
                    navigate(auth.izin('beranda', 'dashboard') ? auth.rute.setelah : auth.rute.beranda);
                });
            }).catch(function (e) { S.gagal(e.message); });
        };
        return;
    }

    /* ================= PORTAL ================= */
    var KONTAK = profilPublik.kontak.map(function (c) { return c.k; });
    var PROFIL = ['nama', 'slug', 'bio', 'profil', 'terima_pesan'].concat(KONTAK);
    var KOLOM = {
        pengguna: PROFIL.concat(['email', 'peran', 'status', 'password']),
        aplikasi: ['kode', 'slug', 'nama', 'kategori', 'url', 'uraian', 'pengguna_id', 'status'],
        akses: ['pengguna_id', 'aplikasi_id', 'tgl', 'sampai', 'status'],
        delegasi: ['pengguna_id', 'izin', 'sampai']
    };
    var saya = null; // profil akun yang login

    // tidak memakai dataset tersimpan di peramban; sisa data demo dibuang
    d.service.loaded = true;
    ['sso.dataset', 'sso.auth_users', 'sso.auth_reset', 'sso.auth_fail'].forEach(function (k) { try { localStorage.removeItem(k); } catch (e) {} });

    function semua(path, page, kumpul) {
        page = page || 1; kumpul = kumpul || [];
        return api('GET', path + (path.indexOf('?') < 0 ? '?' : '&') + 'limit=100&page=' + page).then(function (r) {
            kumpul = kumpul.concat(r.data);
            return r.data.length && kumpul.length < r.total ? semua(path, page + 1, kumpul) : kumpul;
        });
    }
    function baris(tb, o) {
        var r = ui.kosong(tb);
        Object.keys(r).forEach(function (k) { if (o[k] !== null && o[k] !== undefined) { r[k] = o[k]; } });
        return r;
    }
    function isi(tb, rows) { dataset[tb].data = rows.map(function (o) { return baris(tb, o); }); }
    // baris minimal untuk nama yang dirujuk tetapi tidak boleh dibaca penuh
    function lengkapi(tb, o) { if (o.id && !dataset[tb].data.some(function (x) { return x.id == o.id; })) { dataset[tb].data.push(baris(tb, o)); } }
    function kosongkan() { saya = null; Object.keys(dataset).forEach(function (tb) { dataset[tb].data = []; }); }
    function lupakan() { simpanToken(''); auth.db.del('auth_session'); kosongkan(); }

    function muat() {
        if (!token()) { lupakan(); return Promise.resolve(); }
        return api('GET', '/profil').then(function (r) {
            saya = r.data;
            var izin = saya.delegasi.map(function (x) { return x.izin; }), admin = saya.peran === 'admin';
            var boleh = function (n) { return admin || izin.indexOf(n) >= 0; };
            return Promise.all([
                boleh('Pengguna') ? semua('/pengguna') : [],
                boleh('Aplikasi') ? semua('/aplikasi') : semua('/portal').then(function (a) { a.forEach(function (x) { x.status = 'Aktif'; }); return a; }),
                semua('/akses'), semua('/log'), semua('/pesan'), semua('/pesan?kotak=keluar'), semua('/pesan/penerima'),
                admin ? semua('/delegasi') : saya.delegasi.map(function (x, i) { return { id: i + 1, pengguna_id: saya.id, izin: x.izin, sampai: x.sampai }; })
            ]).then(function (h) {
                kosongkan(); saya = r.data;
                isi('pengguna', h[0]);
                dataset.pengguna.data = dataset.pengguna.data.filter(function (x) { return x.id != saya.id; });
                lengkapi('pengguna', saya);
                isi('aplikasi', h[1]); isi('akses', h[2]); isi('log', h[3]); isi('delegasi', h[7]);
                var pesanSemua = h[4].concat(h[5]).filter(function (m, i, a) { return a.findIndex(function (x) { return x.id === m.id; }) === i; });
                isi('pesan', pesanSemua);
                h[6].forEach(function (p) { lengkapi('pengguna', p); });
                h[2].concat(h[3]).forEach(function (x) {
                    lengkapi('pengguna', { id: x.pengguna_id, nama: x.pengguna });
                    lengkapi('aplikasi', { id: x.aplikasi_id, nama: x.aplikasi, kode: x.kode, pengguna_id: x.pemilik_id });
                });
                pesanSemua.forEach(function (m) {
                    lengkapi('pengguna', { id: m.pengirim_id, nama: m.pengirim });
                    lengkapi('pengguna', { id: m.penerima_id, nama: m.penerima });
                });
                // aplikasi ber-slug yang baru ditambahkan admin ikut dikenali sebagai klien SSO
                h[1].forEach(function (a) { if (a.slug && !S.slug(a.slug)) { appSso.klien[a.slug] = { app: a.kode, url: a.url }; } });
                auth.db.set('auth_session', { email: saya.email.toLowerCase(), name: saya.nama, at: Date.now() });
            });
        }).catch(function (e) {
            if (e.status === 401) { lupakan(); } else { d.info(e.message); }
        });
    }

    /* ---- simpan/ubah/hapus: menggantikan penulisan lokal DonatJS ---- */
    function nilai(tb, k, v) {
        if (/_id$/.test(k)) { return v === '' || v == null ? null : Number(v); }
        if (k === 'slug' && v === '' && tb === 'aplikasi') { return null; }
        return String(v == null ? '' : v).trim();
    }
    function kirim(p) {
        var tb = p.t, data = p.data || {};
        if (p.mod === 'delete') {
            return Promise.all(String(p.id).split(',').map(function (id) { return api('DELETE', '/' + tb + '/' + Number(id)); }));
        }
        if (tb === 'pesan') {
            return p.mod === 'create'
                ? api('POST', '/pesan', { penerima_id: Number(data.penerima_id), nama: data.nama, isi: data.isi })
                : api('PUT', '/pesan/' + Number(p.id) + '/dibaca');
        }
        if (!KOLOM[tb]) { return Promise.reject(new Error('Data ini hanya bisa dibaca')); }
        var lama = p.mod === 'update' ? ui.rec(tb, p.id) || {} : null, body = {};
        KOLOM[tb].forEach(function (k) {
            if (!(k in data)) { return; }
            var v = nilai(tb, k, data[k]);
            if (lama) { // hanya kirim yang berubah
                if (String(v == null ? '' : v) === String(lama[k] == null ? '' : lama[k])) { return; }
                if (v === '' && (k === 'slug' || k === 'password')) { return; }
            } else if (v === '' || v === null) { return; }
            body[k] = v;
        });
        if (!lama) { return api('POST', '/' + tb, body); }
        if (!Object.keys(body).length) { return Promise.resolve(); }
        var diriSendiri = tb === 'pengguna' && p.id == saya.id && Object.keys(body).every(function (k) { return PROFIL.indexOf(k) >= 0; });
        return api('PUT', diriSendiri ? '/profil' : '/' + tb + '/' + Number(p.id), body);
    }
    d.service.req = function (p, callback) {
        if (!/^(create|update|delete)$/.test(p.mod)) {
            setTimeout(function () { callback(d.service.local(p)); }, 0); return;
        }
        kirim(p).then(muat).then(function () {
            var tb = dataset[p.t];
            callback(JSON.stringify({ status: true, tb: p.t, tipe: tb.tipe, data: tb.data }));
        }).catch(function (e) {
            if (e.status === 401) { lupakan(); navigate('auth/login/1'); }
            d.info(e.message);
        });
    };

    /* ---- login / logout / sandi ---- */
    auth.login = function (ev) {
        ev.preventDefault();
        if (!auth.checkCap()) { return false; }
        api('POST', '/auth/login', { email: d.gebi('au-email').value.trim().toLowerCase(), password: d.gebi('au-pw').value })
            .then(function (r) { simpanToken(r.data.token); return muat(); })
            .then(function () { auth._menu = null; navigate(auth.izin('beranda', 'dashboard') ? auth.rute.setelah : auth.rute.beranda); })
            .catch(function (e) { auth.msg(e.message); auth.refreshCap(); });
        return false;
    };
    function keluarServer() { return api('POST', '/auth/logout').catch(function () {}).then(lupakan); }
    auth.logout = function () {
        keluarServer().then(function () { auth._menu = null; d.info('Anda sudah keluar'); navigate(auth.rute.beranda); });
    };
    auth.controller.register = auth.controller.forgot = function () {
        auth.shell('Akun lembaga', 'Akun baru dan reset sandi dilakukan oleh admin.',
            '<p class="au-links"><a href="javascript:void(0)" onclick="navigate(\'auth/login/1\')">Kembali ke halaman masuk</a></p>');
    };

    // menu "Sandi Akun": ganti sandi sendiri (sandi pengguna lain diatur admin lewat menu Pengguna)
    lms.controller.akun = function () {
        var f = function (id, label, ac) { return '<div class="au-field"><label for="' + id + '">' + label + '</label><input class="input" id="' + id + '" type="password" autocomplete="' + ac + '" minlength="8" required></div>'; };
        ui.halaman('Sandi Akun', 'Ganti kata sandi Anda', '<form onsubmit="return ssoSandi(event)">' +
            f('sd_lama', 'Sandi lama', 'current-password') + f('sd_baru', 'Sandi baru (min. 8 karakter)', 'new-password') +
            '<div class="aksi-bar"><button type="submit" class="' + css.button + '">Simpan</button></div></form>');
    };
    window.ssoSandi = function (ev) {
        ev.preventDefault();
        api('PUT', '/auth/sandi', { lama: d.gebi('sd_lama').value, baru: d.gebi('sd_baru').value })
            .then(function () { d.info('Sandi diganti'); ev.target.reset(); })
            .catch(function (e) { d.info(e.message); });
        return false;
    };

    /* ---- profil publik (tanpa login) ---- */
    auth.controller.publik = function (slug) {
        var e = ui.esc;
        api('GET', '/publik/' + encodeURIComponent(slug)).then(function (r) {
            var o = r.data;
            auth.shell(e(o.nama), '', ui.detail((o.bio ? [['Tentang', e(o.bio)]] : []).concat(auth.daftarKontak(o))), '720px');
        }).catch(function (x) { auth.shell('Profil tidak ditemukan', e(x.message), '', '720px'); });
    };

    /* ---- penerbit SSO: kode sekali pakai dari server, bukan token buatan peramban ---- */
    S.proses = function () {
        var m = S.ingat(S.MINTA); if (!m) { return false; }
        if (Date.now() - m.at > (appSso.tunggu || 600000)) { S.ingat(S.MINTA, null); return false; }
        if (!auth.session()) { return false; }
        var slug = Object.keys(appSso.klien).filter(function (k) { return appSso.klien[k].app === m.app; })[0];
        S.ingat(S.MINTA, null);
        auth.shell('Mengalihkan', 'Membuka aplikasi...', '');
        api('POST', '/sso/otorisasi', { klien: slug, state: m.state })
            .then(function (r) { location.replace(r.data.redirect); })
            .catch(function (e) {
                if (e.status === 401) { S.ingat(S.MINTA, m); lupakan(); return navigate('auth/login/' + slug); }
                auth.shell('Akses ditolak', ui.esc(e.message), '<p class="au-links"><a href="javascript:void(0)" onclick="navigate(\'' + auth.rute.beranda + '\')">Ke Beranda</a></p>');
            });
        return true;
    };
    var saring = S.saring;
    S.saring = function () {
        if (/^\?logout/.test(location.search) && token()) { keluarServer().then(function () { url(); }); return true; }
        return saring();
    };

    /* ---- rute baru dijalankan setelah data dari server termuat ---- */
    var rute = window.url, siap = muat();
    window.url = function () { var a = arguments; siap.then(function () { rute.apply(null, a); }); };
    document.addEventListener('DOMContentLoaded', function () {
        var f = document.querySelector('#menu .sidebar-footer');
        if (f) { f.textContent = appInfo.organisasi; }
    });
})();
