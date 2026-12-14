<?php
declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| AES-256-GCM TESTING DASHBOARD
| PHP + OpenSSL
| Mode browser dan CLI
|--------------------------------------------------------------------------
*/

const CIPHER = 'aes-256-gcm';

// Mode pengujian
$isCepat = PHP_SAPI === 'cli'
    ? in_array('cepat', $argv ?? [], true)
    : (($_GET['mode'] ?? '') === 'cepat');

$scale = $isCepat ? 0.01 : 1.0;
$n = fn(int $x): int => max(1, (int) round($x * $scale));

if (PHP_SAPI !== 'cli') {
    set_time_limit(0);
}

// Lima teks pengujian asli
$texts = [
    'Halo Dunia',
    'Data rahasia 1',
    'Pengujian kerahasiaan data digital.',
    'Integritas data diuji dengan mengubah satu bit.',
    'Enkripsi terautentikasi menjamin kerahasiaan dan integritas pesan teks berbahasa Indonesia.',
];

// ==========================================================
// FUNGSI BANTU
// ==========================================================

function enc(string $pt, string $key, string $iv, string $aad = ''): array {
    $tag = '';
    $ct = openssl_encrypt(
        $pt, CIPHER, $key, OPENSSL_RAW_DATA,
        $iv, $tag, $aad, 16
    );
    return [$ct, $tag];
}

function dec(
    string $ct,
    string $key,
    string $iv,
    string $tag,
    string $aad = '',
    bool $cekPanjang = true
) {
    if ($tag === '') return false;

    if ($cekPanjang && (strlen($tag) !== 16 || strlen($iv) !== 12)) {
        return false;
    }

    return @openssl_decrypt(
        $ct, CIPHER, $key, OPENSSL_RAW_DATA,
        $iv, $tag, $aad
    );
}

function flip(string $s, int $byte = 0, int $bit = 0): string {
    $s[$byte] = chr(ord($s[$byte]) ^ (1 << $bit));
    return $s;
}

$POP = [];

for ($i = 0; $i < 256; $i++) {
    $POP[$i] = substr_count(decbin($i), '1');
}

function bitdiff(string $a, string $b): int {
    global $POP;

    $d = 0;
    $l = min(strlen($a), strlen($b));

    for ($i = 0; $i < $l; $i++) {
        $d += $POP[ord($a[$i]) ^ ord($b[$i])];
    }

    return $d;
}

function entropi(string $s): float {
    $h = 0.0;
    $len = strlen($s);

    foreach (count_chars($s, 1) as $c) {
        $p = $c / $len;
        $h -= $p * log($p, 2);
    }

    return $h;
}

function chi2(string $s): float {
    $cnt = array_fill(0, 256, 0);

    foreach (count_chars($s, 1) as $b => $c) {
        $cnt[$b] = $c;
    }

    $e = strlen($s) / 256;
    $x = 0.0;

    foreach ($cnt as $o) {
        $x += (($o - $e) ** 2) / $e;
    }

    return $x;
}

function erf_aprox(float $x): float {
    $s = $x < 0 ? -1 : 1;
    $x = abs($x);

    $t = 1 / (1 + 0.3275911 * $x);

    $y = 1 - (((((1.061405429 * $t - 1.453152027) * $t)
        + 1.421413741) * $t - 0.284496736) * $t
        + 0.254829592) * $t * exp(-$x * $x);

    return $s * $y;
}

function p_chi2(float $x, int $df): float {
    $z = (($x / $df) ** (1 / 3)
        - (1 - 2 / (9 * $df)))
        / sqrt(2 / (9 * $df));

    return 1 - 0.5 * (1 + erf_aprox($z / sqrt(2)));
}

function judul(string $t): void {
    echo "\n=== $t ===\n";
}

// ==========================================================
// MULAI MENAMPUNG HASIL PENGUJIAN
// ==========================================================

ob_start();

// ==========================================================
// LINGKUNGAN
// ==========================================================

judul('LINGKUNGAN');

echo 'PHP ' . PHP_VERSION . ' | '
    . OPENSSL_VERSION_TEXT . ' | '
    . php_uname('s') . ' '
    . php_uname('m') . "\n";

echo 'Panjang teks (byte): '
    . implode(', ', array_map('strlen', $texts)) . "\n";

echo 'Skala iterasi: ' . $scale . "\n";

// ==========================================================
// A. FUNGSIONAL
// ==========================================================

judul('A. FUNGSIONAL: 5 TEKS, 5 BATCH');

$key = random_bytes(32);

foreach ($texts as $i => $t) {
    $iv = random_bytes(12);

    [$ct, $tag] = enc($t, $key, $iv);

    echo 'Teks ' . ($i + 1) . ': '
        . (dec($ct, $key, $iv, $tag) === $t
            ? 'identik' : 'BEDA')
        . "\n";
}

$cycles = $n(100000);

for ($b = 1; $b <= 5; $b++) {
    $ok = 0;

    for ($i = 0; $i < $cycles; $i++) {
        $t = $texts[$i % 5];
        $iv = random_bytes(12);

        [$ct, $tag] = enc($t, $key, $iv);

        if (dec($ct, $key, $iv, $tag) === $t) {
            $ok++;
        }
    }

    echo "Batch $b: $ok dari $cycles siklus berhasil\n";
}

// ==========================================================
// B. SATU BIT CIPHERTEXT DIUBAH
// ==========================================================

judul('B. SATU BIT CIPHERTEXT DIUBAH (5 TEKS)');

foreach ($texts as $i => $t) {
    $iv = random_bytes(12);

    [$ct, $tag] = enc($t, $key, $iv);

    $r = dec(flip($ct), $key, $iv, $tag);

    echo 'Teks ' . ($i + 1) . ': '
        . ($r === false ? 'ditolak (false)' : 'DITERIMA')
        . "\n";
}

// ==========================================================
// C. SKENARIO MANIPULASI
// ==========================================================

judul('C. SKENARIO MANIPULASI (TEKS 91 BYTE, AAD)');

$t = $texts[4];
$aad = 'header-v1';
$iv = random_bytes(12);

[$ct, $tag] = enc($t, $key, $iv, $aad);

$st = fn($r) => $r === false
    ? 'ditolak'
    : ($r === $t ? 'berhasil didekripsi' : 'diterima tapi BEDA');

echo 'Kontrol                  : '
    . $st(dec($ct, $key, $iv, $tag, $aad)) . "\n";

echo '1 bit ciphertext         : '
    . $st(dec(flip($ct), $key, $iv, $tag, $aad)) . "\n";

echo '1 bit tag                : '
    . $st(dec($ct, $key, $iv, flip($tag), $aad)) . "\n";

echo '1 bit nonce              : '
    . $st(dec($ct, $key, flip($iv), $tag, $aad)) . "\n";

echo 'AAD diubah               : '
    . $st(dec($ct, $key, $iv, $tag, 'header-v2')) . "\n";

echo 'Kunci salah              : '
    . $st(dec($ct, random_bytes(32), $iv, $tag, $aad)) . "\n";

echo 'Ciphertext dipotong 1 B  : '
    . $st(dec(substr($ct, 0, -1), $key, $iv, $tag, $aad)) . "\n";

foreach ([15, 8, 4] as $L) {
    $tp = substr($tag, 0, $L);

    echo "Tag $L byte, tanpa cek panjang : "
        . $st(dec($ct, $key, $iv, $tp, $aad, false)) . "\n";

    echo "Tag $L byte, dengan cek panjang: "
        . $st(dec($ct, $key, $iv, $tp, $aad, true)) . "\n";
}

// ==========================================================
// D. NONCE DIPAKAI ULANG
// ==========================================================

judul('D. NONCE DIPAKAI ULANG');

$iv = random_bytes(12);

$p1 = $texts[3];
$p2 = str_pad($texts[2], strlen($p1), '.');

[$c1] = enc($p1, $key, $iv);
[$c2] = enc($p2, $key, $iv);

echo 'XOR ciphertext == XOR teks asli: '
    . (($c1 ^ $c2) === ($p1 ^ $p2)
        ? 'ya (bocor)' : 'tidak')
    . "\n";

// ==========================================================
// E. INDIKATOR KERAHASIAAN
// ==========================================================

judul('E. INDIKATOR KERAHASIAAN');

$pairs = $n(10000);

$bitMin = 9;
$bitMax = 0;
$sameMin = 9;
$sameMax = 0;
$sub4 = 0;
$wrong = 0;
$total = 0;

foreach ($texts as $t) {
    $bits = 0;
    $same = 0;
    $len = strlen($t);

    for ($i = 0; $i < $pairs; $i++) {
        $k = random_bytes(32);
        $iv = random_bytes(12);

        [$ct, $tag] = enc($t, $k, $iv);

        $bits += bitdiff($t, $ct);

        for ($j = 0; $j < $len; $j++) {
            if ($t[$j] === $ct[$j]) {
                $same++;
            }
        }

        for ($j = 0; $j + 4 <= $len; $j++) {
            if (strpos($ct, substr($t, $j, 4)) !== false) {
                $sub4++;
            }
        }

        if (dec($ct, random_bytes(32), $iv, $tag) !== false) {
            $wrong++;
        }

        $total++;
    }

    $pb = $bits / ($pairs * $len * 8);
    $ps = $same / ($pairs * $len);

    $bitMin = min($bitMin, $pb);
    $bitMax = max($bitMax, $pb);

    $sameMin = min($sameMin, $ps);
    $sameMax = max($sameMax, $ps);
}

printf(
    "Proporsi bit berbeda        : %.4f - %.4f (acuan 0,5)\n",
    $bitMin, $bitMax
);

printf(
    "Proporsi byte sama (posisi) : %.4f - %.4f (acuan 0,0039)\n",
    $sameMin, $sameMax
);

echo "Potongan teks asli 4 byte   : $sub4 dari $total enkripsi\n";
echo "Dekripsi kunci salah sukses : $wrong dari $total\n";

// ==========================================================
// CIPHERTEXT UNIK
// ==========================================================

$uniq = [];
$m = $n(100000);
$k = random_bytes(32);

for ($i = 0; $i < $m; $i++) {
    [$ct] = enc($texts[4], $k, random_bytes(12));
    $uniq[$ct] = true;
}

echo 'Ciphertext unik             : '
    . count($uniq) . " dari $m\n";

unset($uniq);

// ==========================================================
// ENTROPI DAN CHI-KUADRAT
// ==========================================================

$big = substr(
    str_repeat($texts[4], intdiv(1048576, strlen($texts[4])) + 1),
    0,
    1048576
);

[$bc] = enc($big, random_bytes(32), random_bytes(12));

printf(
    "Entropi 1 MB (asli -> cipher): %.4f -> %.4f bit/byte\n",
    entropi($big),
    entropi($bc)
);

$x2 = chi2($bc);

printf(
    "Chi-kuadrat (asli -> cipher): %.0f -> %.1f (df=255, p~%.3f, aproksimasi)\n",
    chi2($big),
    $x2,
    p_chi2($x2, 255)
);

// ==========================================================
// PERUBAHAN BIT KUNCI DAN TEKS
// ==========================================================

$tr = $n(2000);
$kb = 0;
$tb = 0;
$pc = 0;
$pt_ = 0;
$t = $texts[4];

for ($i = 0; $i < $tr; $i++) {
    $k = random_bytes(32);
    $iv = random_bytes(12);

    [$c0, $g0] = enc($t, $k, $iv);

    [$c1, $g1] = enc(
        $t,
        flip($k, random_int(0, 31), random_int(0, 7)),
        $iv
    );

    $kb += bitdiff($c0, $c1) / (strlen($c0) * 8);

    [$c2, $g2] = enc(
        flip($t, random_int(0, strlen($t) - 1), random_int(0, 7)),
        $k,
        $iv
    );

    $pc += bitdiff($c0, $c2);
    $pt_ += bitdiff($g0, $g2) / 128;
}

printf(
    "1 bit kunci   -> bagian bit ciphertext berubah: %.4f\n",
    $kb / $tr
);

printf(
    "1 bit teks    -> bit ciphertext berubah: %.2f ; bagian bit tag berubah: %.4f\n",
    $pc / $tr,
    $pt_ / $tr
);

echo "\nSelesai.\n";

// ==========================================================
// AMBIL HASIL PENGUJIAN
// ==========================================================

$hasil = ob_get_clean();

// Mode terminal: tampilkan teks biasa
if (PHP_SAPI === 'cli') {
    echo $hasil;
    exit;
}

// Mode browser: tampilkan dashboard HTML
header('Content-Type: text/html; charset=utf-8');

$statusOpenSSL = extension_loaded('openssl')
    && in_array(CIPHER, openssl_get_cipher_methods(), true);

?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>AES-256-GCM Testing Dashboard</title>

<style>
* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 30px 18px;
    background: #0f172a;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
}

.container {
    max-width: 1100px;
    margin: auto;
}

.header {
    background: #1e293b;
    border: 1px solid #334155;
    border-left: 5px solid #38bdf8;
    padding: 25px;
    border-radius: 14px;
    margin-bottom: 22px;
}

h1 {
    color: #88f838;
    margin: 0 0 10px;
    font-size: 27px;
}

.subtitle {
    color: #94a3b8;
    line-height: 1.6;
}

.status {
    display: inline-block;
    background: #064e3b;
    color: #6ee7b7;
    padding: 8px 14px;
    border-radius: 20px;
    margin-top: 17px;
    font-size: 13px;
    font-weight: bold;
}

.info {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
    margin-bottom: 22px;
}

.card {
    background: #1e293b;
    border: 1px solid #334155;
    padding: 20px;
    border-radius: 12px;
}

.card small {
    color: #94a3b8;
    display: block;
    margin-bottom: 9px;
}

.card strong {
    font-size: 19px;
    color: #aef838;
}

.result {
    background: #1e293b;
    border: 1px solid #334155;
    padding: 25px;
    border-radius: 14px;
}

.result h2 {
    color: #82f838;
    font-size: 19px;
    margin-top: 0;
}

pre {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-family: Consolas, monospace;
    font-size: 13px;
    line-height: 1.85;
    color: #cbd5e1;
}

.actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 20px;
}

.btn {
    display: inline-block;
    text-decoration: none;
    background: #16c035;
    color: white;
    padding: 11px 17px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: bold;
}

.btn:hover {
    background: #0369a1;
}

.btn.secondary {
    background: #334155;
}

.footer {
    text-align: center;
    color: #64748b;
    margin-top: 24px;
    font-size: 12px;
    line-height: 1.8;
}

@media(max-width:650px) {
    body {
        padding: 15px 10px;
    }

    .info {
        grid-template-columns: 1fr;
    }

    .header, .result {
        padding: 17px;
    }

    h1 {
        font-size: 22px;
    }

    pre {
        font-size: 12px;
    }
}
</style>
</head>

<body>

<div class="container">

    <div class="header">
        <h1>AES-256-GCM</h1>

        <div class="subtitle">
            Cryptography Testing Dashboard<br>
            Pengujian Fungsional, Integritas dan Kerahasiaan Data
        </div>

        <div class="status">
            <?php echo $statusOpenSSL
                ? '● OPENSSL & AES-256-GCM AKTIF'
                : '● OPENSSL TIDAK TERSEDIA'; ?>
        </div>
    </div>

    <div class="info">

        <div class="card">
            <small>PHP VERSION</small>
            <strong><?php echo htmlspecialchars(PHP_VERSION); ?></strong>
        </div>

        <div class="card">
            <small>OPENSSL VERSION</small>
            <strong><?php echo htmlspecialchars(OPENSSL_VERSION_TEXT); ?></strong>
        </div>

        <div class="card">
            <small>MODE PENGUJIAN</small>
            <strong><?php echo $isCepat ? 'CEPAT' : 'PENUH'; ?></strong>
        </div>

    </div>

    <div class="result">

        <h2>Hasil Pengujian Kriptografi</h2>

        <pre><?php
        echo htmlspecialchars(
            $hasil,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
        ?></pre>

        <div class="actions">
            <a class="btn" href="?mode=cepat">
                Jalankan Mode Cepat
            </a>

            <a class="btn secondary" href="?">
                Jalankan Mode Penuh
            </a>
        </div>

    </div>

    <div class="footer">
        AES-256-GCM Cryptography Testing<br>
        PHP <?php echo htmlspecialchars(PHP_VERSION); ?>
        | OpenSSL <?php echo htmlspecialchars(OPENSSL_VERSION_TEXT); ?><br>
        Pengujian dilakukan pada lingkungan lokal XAMPP.
    </div>

</div>

</body>
</html>