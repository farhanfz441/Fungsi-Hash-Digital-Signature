<?php
// ============================================================
// FUNGSI HELPER: Cari path openssl.cnf secara otomatis
// Dibuat berdasarkan cari_openssl.php dari modul praktikum
// ============================================================
function find_openssl_config() {
    // Strategi 1: dari environment variable OPENSSL_CONF
    $env = getenv('OPENSSL_CONF');
    if ($env && file_exists($env)) return $env;

    // Strategi 2: cari di path umum Laragon & XAMPP semua drive
    $drives  = ['C', 'D', 'E', 'F'];
    $targets = ['openssl.cnf', 'openssl.cfg'];
    foreach ($drives as $drive) {
        $paths = [
            // Laragon — berbagai versi PHP
            "$drive:/laragon/bin/php/php-8.1.10-Win32-vs16-x64/extras/ssl",
            "$drive:/laragon/bin/php/php-8.2.0-Win32-vs16-x64/extras/ssl",
            "$drive:/laragon/bin/php/php-8.0.0-Win32-vs16-x64/extras/ssl",
            "$drive:/laragon/bin/php/php-7.4.0-Win32-vc15-x64/extras/ssl",
            "$drive:/laragon/etc/ssl",
            "$drive:/laragon/bin/openssl",
            // XAMPP
            "$drive:/xampp/apache/conf",
            "$drive:/xampp/php/extras/ssl",
            // OpenSSL standalone
            "$drive:/Program Files/OpenSSL-Win64/bin",
            "$drive:/Program Files (x86)/OpenSSL-Win32/bin",
        ];
        foreach ($paths as $path) {
            foreach ($targets as $file) {
                $full = $path . '/' . $file;
                if (file_exists($full)) return $full;
            }
        }
    }

    // Strategi 3: coba deteksi dari direktori php.ini yang aktif
    $iniDir = dirname(php_ini_loaded_file());
    foreach ($targets as $file) {
        $full = $iniDir . '/extras/ssl/' . $file;
        if (file_exists($full)) return $full;
    }

    return null; // tidak ditemukan, akan coba tanpa config
}

// ============================================================
// FUNGSI 1: Generate RSA Key Pair
// Otomatis mendeteksi path openssl.cnf — tidak perlu edit manual
// ============================================================
function generate_rsa_keys() {
    $configPath = find_openssl_config();

    // Strategi A: dengan config file (lebih stabil)
    if ($configPath) {
        $config = [
            "digest_alg"       => "sha256",
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
            "config"           => $configPath,
        ];
        $res = openssl_pkey_new($config);
        if ($res) {
            openssl_pkey_export($res, $private_key, null, $config);
            $key_details = openssl_pkey_get_details($res);
            return ['public' => $key_details["key"], 'private' => $private_key, 'config_used' => $configPath];
        }
    }

    // Strategi B: tanpa config file (trick dari cari_openssl.php modul)
    // putenv kosongkan OPENSSL_CONF agar PHP tidak mencari file yang salah
    putenv('OPENSSL_CONF=');
    $config_minimal = [
        "digest_alg"       => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    ];
    $res = @openssl_pkey_new($config_minimal);
    if ($res) {
        openssl_pkey_export($res, $private_key);
        $key_details = openssl_pkey_get_details($res);
        return ['public' => $key_details["key"], 'private' => $private_key, 'config_used' => '(tanpa config file)'];
    }

    // Kedua strategi gagal — kumpulkan semua pesan error OpenSSL
    $errors = [];
    while ($msg = openssl_error_string()) $errors[] = $msg;
    return [
        'error' => "Gagal generate key.\n"
                 . "Config dicari di: " . ($configPath ?? 'tidak ditemukan') . "\n"
                 . "Error OpenSSL: " . (empty($errors) ? '(tidak ada detail)' : implode(' | ', $errors)) . "\n"
                 . "Jalankan cari_openssl.php untuk diagnosa lebih lanjut."
    ];
}

// ============================================================
// FUNGSI 2: Tanda Tangani Dokumen (Sign)
// openssl_sign() mengunci dokumen dengan Private Key
// ============================================================
function sign_document($data, $private_key_string) {
    // Bersihkan whitespace berlebih yang sering terjadi saat copy-paste
    $private_key_string = trim($private_key_string);

    // Load key sebagai resource object — ini yang sering lupa dilakukan
    $key_resource = openssl_pkey_get_private($private_key_string);

    // Jika gagal dan tidak ada header PEM, coba wrap manual
    if (!$key_resource && strpos($private_key_string, '-----') === false) {
        $wrapped = "-----BEGIN PRIVATE KEY-----\n"
                 . chunk_split($private_key_string, 64, "\n")
                 . "-----END PRIVATE KEY-----";
        $key_resource = openssl_pkey_get_private($wrapped);
    }

    if (!$key_resource) {
        $err = [];
        while ($msg = openssl_error_string()) $err[] = $msg;
        return ['error' => 'Private Key tidak valid. Pastikan copy dari header sampai footer PEM lengkap. Detail: ' . implode(' | ', $err)];
    }

    $signature = '';
    $success = openssl_sign($data, $signature, $key_resource, OPENSSL_ALGO_SHA256);

    if ($success) {
        return ['signature' => base64_encode($signature)];
    }

    $err = [];
    while ($msg = openssl_error_string()) $err[] = $msg;
    return ['error' => 'Gagal sign. ' . implode(' | ', $err)];
}

// ============================================================
// FUNGSI 3: Verifikasi Keaslian Dokumen
// openssl_verify() sebagai "hakim" — cocokkan signature vs dokumen
// ============================================================
function verify_document($dokumen, $signature_b64, $public_key_string) {
    // Bersihkan whitespace copy-paste
    $public_key_string = trim($public_key_string);
    $signature_b64     = trim($signature_b64);

    // Load public key sebagai resource object
    $public_key = openssl_pkey_get_public($public_key_string);
    if (!$public_key) {
        return "Error: Public Key tidak valid. Pastikan copy dari -----BEGIN PUBLIC KEY----- sampai -----END PUBLIC KEY----- lengkap.";
    }

    // Decode Base64 signature ke biner
    $signature_biner = base64_decode($signature_b64, true);
    if ($signature_biner === false || $signature_biner === '') {
        return "Error: Format Signature bukan Base64 yang valid. Pastikan salin seluruh hasil Sign tanpa spasi tambahan.";
    }

    $status = openssl_verify($dokumen, $signature_biner, $public_key, OPENSSL_ALGO_SHA256);

    if ($status === 1) {
        return "✅ SAH! Dokumen ASLI dan tidak dimodifikasi.";
    } elseif ($status === 0) {
        return "❌ PALSU! Dokumen telah dimodifikasi (tidak cocok dengan signature).";
    } else {
        $err = [];
        while ($msg = openssl_error_string()) $err[] = $msg;
        return "Error saat verifikasi: " . implode(' | ', $err);
    }
}

// ============================================================
// LOGIKA FORM — switch-case untuk 3 aksi
// ============================================================
$hasil = "";
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $aksi  = $_POST['aksi']      ?? '';
    $dok   = $_POST['dokumen']   ?? '';
    $sign  = $_POST['signature'] ?? '';
    $kunci = $_POST['kunci']     ?? '';

    switch ($aksi) {
        case 'generate':
            $keys = generate_rsa_keys();
            if (isset($keys['error'])) {
                $hasil = "ERROR: " . $keys['error'];
            } else {
                $hasil = "✅ Key berhasil di-generate!\n"
                       . "Config digunakan: " . $keys['config_used'] . "\n"
                       . str_repeat("─", 48) . "\n"
                       . "=== PRIVATE KEY (Simpan rahasia! Untuk Sign) ===\n"
                       . $keys['private']
                       . "\n=== PUBLIC KEY (Boleh dibagikan, untuk Verify) ===\n"
                       . $keys['public'];
            }
            break;

        case 'sign':
            if (empty($dok) || empty($kunci)) {
                $hasil = "Error: Dokumen dan Private Key tidak boleh kosong.";
            } else {
                $result = sign_document($dok, $kunci);
                if (isset($result['signature'])) {
                    $hasil = "=== SIGNATURE (Base64) — salin seluruh teks ini ===\n\n" . $result['signature'];
                } else {
                    $hasil = "Error: " . $result['error'];
                }
            }
            break;

        case 'verify':
            if (empty($dok) || empty($sign) || empty($kunci)) {
                $hasil = "Error: Dokumen, Signature, dan Public Key semuanya wajib diisi.";
            } else {
                $hasil = verify_document($dok, $sign, $kunci);
            }
            break;

        default:
            $hasil = "Error: Aksi tidak dikenali.";
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sistem Digital Signature — Verifikator Dokumen</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', sans-serif;
            margin: 0;
            background: #f5f5f5;
            color: #1a1a1a;
            line-height: 1.6;
        }
        .container {
            max-width: 800px;
            margin: 40px auto;
            background: #fff;
            padding: 36px 40px;
            border-radius: 12px;
            box-shadow: 0 2px 16px rgba(0,0,0,0.08);
        }
        h2 {
            margin: 0 0 4px;
            font-size: 1.5rem;
            font-weight: 600;
        }
        .subtitle {
            color: #666;
            font-size: 0.88rem;
            margin-bottom: 28px;
            padding-bottom: 20px;
            border-bottom: 1px solid #eee;
        }
        .form-group { margin-bottom: 18px; }
        label {
            display: block;
            font-size: 0.82rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #555;
            margin-bottom: 6px;
        }
        select, textarea {
            width: 100%;
            padding: 10px 14px;
            border: 1.5px solid #ddd;
            border-radius: 8px;
            font-family: inherit;
            font-size: 0.9rem;
            background: #fafafa;
            transition: border-color 0.2s;
            color: #1a1a1a;
        }
        select:focus, textarea:focus {
            outline: none;
            border-color: #4f6ef7;
            background: #fff;
        }
        textarea { height: 110px; resize: vertical; font-family: 'Courier New', monospace; font-size: 0.82rem; }
        select { height: 42px; cursor: pointer; }

        /* Aksi info badges */
        .aksi-info {
            display: flex;
            gap: 8px;
            margin-bottom: 20px;
            flex-wrap: wrap;
        }
        .badge {
            font-size: 0.75rem;
            padding: 4px 12px;
            border-radius: 999px;
            font-weight: 500;
        }
        .badge-1 { background: #e8f0fe; color: #1a56db; }
        .badge-2 { background: #fef3c7; color: #92400e; }
        .badge-3 { background: #d1fae5; color: #065f46; }

        button {
            background: #4f6ef7;
            color: #fff;
            border: none;
            padding: 12px 28px;
            border-radius: 8px;
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.2s, transform 0.1s;
        }
        button:hover { background: #3b5bdb; }
        button:active { transform: scale(0.98); }

        /* Hasil */
        .hasil-box {
            margin-top: 28px;
            padding-top: 24px;
            border-top: 1px solid #eee;
        }
        .hasil-label {
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #888;
            margin-bottom: 10px;
        }
        .hasil {
            background: #f8f9fa;
            border-left: 4px solid #4f6ef7;
            border-radius: 0 8px 8px 0;
            padding: 16px 18px;
            white-space: pre-wrap;
            word-break: break-all;
            font-family: 'Courier New', monospace;
            font-size: 0.82rem;
            line-height: 1.7;
            color: #1a1a1a;
            max-height: 320px;
            overflow-y: auto;
        }
        .hasil.sah   { border-left-color: #10b981; background: #f0fdf4; color: #065f46; font-size: 1rem; font-family: inherit; font-weight: 600; }
        .hasil.palsu { border-left-color: #ef4444; background: #fef2f2; color: #991b1b; font-size: 1rem; font-family: inherit; font-weight: 600; }
        .hasil.error { border-left-color: #f59e0b; background: #fffbeb; }

        /* Copy button */
        .hasil-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
        .copy-btn {
            background: transparent;
            color: #888;
            border: 1px solid #ddd;
            padding: 4px 12px;
            border-radius: 6px;
            font-size: 0.75rem;
            cursor: pointer;
            font-weight: 500;
        }
        .copy-btn:hover { border-color: #4f6ef7; color: #4f6ef7; background: #f0f4ff; }

        /* Identitas */
        .identitas {
            margin-top: 32px;
            padding-top: 20px;
            border-top: 1px solid #eee;
            font-size: 0.82rem;
            color: #666;
            line-height: 1.9;
        }
        .identitas strong { color: #1a1a1a; }
    </style>
</head>
<body>
<div class="container">

    <h2>Sistem Digital Signature</h2>
    <p class="subtitle">Verifikator Keaslian Dokumen menggunakan RSA + SHA-256 &mdash; Praktikum Kriptografi</p>

    <div class="aksi-info">
        <span class="badge badge-1">1. Generate Key</span>
        <span class="badge badge-2">2. Tanda Tangani (Sign)</span>
        <span class="badge badge-3">3. Verifikasi Keaslian</span>
    </div>

    <form method="POST">

        <div class="form-group">
            <label for="aksi">Pilih Aksi</label>
            <select name="aksi" id="aksi">
                <option value="generate">1. Generate Keypair (Private + Public Key)</option>
                <option value="sign">2. Tanda Tangani Dokumen (Sign)</option>
                <option value="verify">3. Verifikasi Keaslian Dokumen</option>
            </select>
        </div>

        <div class="form-group">
            <label for="dokumen">Dokumen</label>
            <textarea name="dokumen" id="dokumen"
                placeholder="Contoh: Transfer ke Budi: Rp 100.000&#10;(Kosongkan jika hanya Generate Key)"><?= htmlspecialchars($_POST['dokumen'] ?? '') ?></textarea>
        </div>

        <div class="form-group">
            <label for="signature">Signature — untuk Verifikasi</label>
            <textarea name="signature" id="signature"
                placeholder="Paste Base64 signature di sini (hasil dari langkah Sign)..."><?= htmlspecialchars($_POST['signature'] ?? '') ?></textarea>
        </div>

        <div class="form-group">
            <label for="kunci">Kunci — Private Key (Sign) / Public Key (Verify)</label>
            <textarea name="kunci" id="kunci" style="height:130px"
                placeholder="Paste kunci PEM di sini, contoh:&#10;-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"><?= htmlspecialchars($_POST['kunci'] ?? '') ?></textarea>
        </div>

        <button type="submit">Jalankan Proses</button>

    </form>

    <?php if (!empty($hasil)): ?>
    <div class="hasil-box">
        <div class="hasil-header">
            <div class="hasil-label">Hasil</div>
            <button type="button" class="copy-btn" onclick="salinHasil()">Salin</button>
        </div>
        <?php
            // Tentukan kelas CSS berdasarkan isi hasil
            $kelasHasil = 'hasil';
            if (str_contains($hasil, '✅')) $kelasHasil .= ' sah';
            elseif (str_contains($hasil, '❌')) $kelasHasil .= ' palsu';
            elseif (str_starts_with($hasil, 'Error') || str_starts_with($hasil, 'ERROR')) $kelasHasil .= ' error';
        ?>
        <div class="<?= $kelasHasil ?>" id="hasilOutput"><?= htmlspecialchars($hasil) ?></div>
    </div>
    <?php endif; ?>

    <div class="identitas">
        <strong>Nama</strong>&nbsp;&nbsp;&nbsp;: Muhammad Farhan Fauzi<br>
        <strong>NIM</strong>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;: 231220108<br>
        <strong>Kelas</strong>&nbsp;&nbsp;&nbsp;: TI-31<br>
        <strong>Prodi</strong>&nbsp;&nbsp;&nbsp;: Teknik Informatika<br>
        <strong>Kampus</strong>&nbsp;: Universitas Muhammadiyah Pontianak<br>
        <strong>Matkul</strong>&nbsp;: Kriptografi
    </div>

</div>

<script>
function salinHasil() {
    const el = document.getElementById('hasilOutput');
    if (!el) return;
    navigator.clipboard.writeText(el.innerText).then(() => {
        const btn = document.querySelector('.copy-btn');
        btn.textContent = 'Tersalin!';
        setTimeout(() => btn.textContent = 'Salin', 2000);
    });
}
</script>
</body>
</html>