<?php
/**
 * wp-payload-scanner.php
 *
 * Alat pertahanan: memindai instalasi WordPress/PHP untuk mendeteksi
 * payload berbahaya (webshell, kode injeksi, obfuscation).
 *
 * Pemakaian:
 *   php wp-payload-scanner.php /path/ke/wordpress [--json]
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

/* ------------------------------------------------------------------ *
 * 1. Parameter
 * ------------------------------------------------------------------ */
$args   = $_SERVER['argv'];
array_shift($args); // buang nama skrip

$root   = null;
$asJson = false;
foreach ($args as $a) {
    if ($a === '--json') { $asJson = true; continue; }
    if ($root === null)  { $root  = $a; }
}

if ($root === null) {
    fwrite(STDERR, "Penggunaan: php wp-payload-scanner.php <root> [--json]\n");
    exit(2);
}
$root = realpath($root);
if ($root === false || !is_dir($root)) {
    fwrite(STDERR, "Error: direktori tidak ditemukan: $root\n");
    exit(2);
}

/* ------------------------------------------------------------------ *
 * 2. Signature & heuristik
 * ------------------------------------------------------------------ */
// Fungsi PHP yang berbahaya/diobfuskat. value = tingkat keparahan.
$dangerFns = [
    'eval'            => 'high',
    'assert'          => 'high',
    'preg_replace'    => 'high',   // modifier /e
    'create_function' => 'high',   // deprecated tapi masih sering dipakai webshell
    'system'          => 'high',
    'exec'            => 'high',
    'shell_exec'      => 'high',
    'passthru'        => 'high',
    'proc_open'       => 'high',
    'popen'           => 'high',
    'pcntl_exec'      => 'high',
    'base64_decode'   => 'medium',
    'gzinflate'       => 'medium',
    'gzuncompress'    => 'medium',
    'str_rot13'       => 'medium',
    'pack'            => 'low',
];

// Token obfuscation / webshell umum.
$suspiciousTokens = [
    '/\$_(?:GET|POST|REQUEST|COOKIE)\[/'        => 'high', // input user langsung digunakan
    '/chr\s*\(\s*\d+/'                          => 'medium',
    '/\$_?(?:GLOBALS|SERVER)\["[^"]+"\]\s*\(/'  => 'high', // pemanggilan variabel dinamis
    '/\$(?:[a-z_]+)\s*\(/'                      => 'medium', // variable function
];

$excludeDirs = [
    'wp-content/uploads',
    'node_modules',
    'vendor',
    'cache',
    '.git',
    'wp-content/cache',
];

/* ------------------------------------------------------------------ *
 * 3. Skrip scan
 * ------------------------------------------------------------------ */
$findings = [];
$checked  = 0;
$maxDepth = 20;

function isExcluded(string $abs, string $root, array $excl): bool {
    $rel = substr($abs, strlen($root) + 1);
    foreach ($excl as $d) {
        if ($rel === $d || strpos($rel, $d . '/') === 0) return true;
    }
    return false;
}

$rii = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::LEAVES_ONLY
);
$rii->setMaxDepth($maxDepth);

foreach ($rii as $file) {
    /** @var SplFileInfo $file */
    if (!$file->isFile()) continue;
    $ext = strtolower(pathinfo($file->getFilename(), PATHINFO_EXTENSION));
    if (!in_array($ext, ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar'], true)) continue;
    if (isExcluded($file->getPathname(), $root, $excludeDirs)) continue;

    $size = $file->getSize();
    if ($size === 0 || $size > 5 * 1024 * 1024) continue;
    $content = @file_get_contents($file->getPathname());
    if ($content === false) continue;
    $checked++;

    $fileFindings = [];

    // 3a. Deteksi fungsi berbahaya (jangan match kata yang dikomentari).
    $stripped = preg_replace('#/\*.*?\*/#s', '', $content);
    $stripped = preg_replace('#^\s*(//|#).*$#m', '', $stripped);

    foreach ($dangerFns as $fn => $sev) {
        if (preg_match('/\b' . preg_quote($fn, '/') . '\s*\(/i', $stripped)) {
            $fileFindings[] = ['type' => 'danger_fn', 'detail' => "$fn()", 'severity' => $sev];
        }
    }
    if (preg_match('/preg_replace\s*\(\s*[\'"][^"\']*e[\'"\s]/i', $stripped)) {
        $fileFindings[] = ['type' => 'preg_e', 'detail' => 'preg_replace modifier /e', 'severity' => 'high'];
    }

    // 3b. Token obfuscation.
    foreach ($suspiciousTokens as $re => $sev) {
        if (preg_match($re, $content)) {
            $fileFindings[] = ['type' => 'token', 'detail' => $re, 'severity' => $sev];
        }
    }

    // 3c. Heuristik: string base64/hex panjang di tengah kode.
    if (preg_match('/[A-Za-z0-9+\/]{80,}={0,2}/', $content)) {
        $fileFindings[] = ['type' => 'base64_blob', 'detail' => 'blob base64 panjang', 'severity' => 'medium'];
    }
    if (preg_match('/[0-9a-fA-F]{80,}/', $content)) {
        $fileFindings[] = ['type' => 'hex_blob', 'detail' => 'blob hex panjang', 'severity' => 'medium'];
    }

    // 3d. eval / assert dengan argumen dinamis (concatenation atau user input).
    if (preg_match('/\b(?:eval|assert)\s*\([^)]*\$[\s\w_\-\>\[\]]+/i', $stripped)) {
        $fileFindings[] = ['type' => 'dynamic_eval', 'detail' => 'eval/assert argumen dinamis', 'severity' => 'high'];
    }

    if ($fileFindings) {
        $findings[] = [
            'file'     => substr($file->getPathname(), strlen($root) + 1),
            'size'     => $size,
            'issues'   => $fileFindings,
        ];
    }
}

/* ------------------------------------------------------------------ *
 * 4. Output
 * ------------------------------------------------------------------ */
if ($asJson) {
    echo json_encode(['root' => $root, 'checked' => $checked, 'findings' => $findings], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);
}

echo "Scan root : $root\n";
echo "File dicek: $checked\n";
echo str_repeat('-', 70) . "\n";

if (!$findings) {
    echo "Tidak ada temuan.\n";
    exit(0);
}

$summary = ['high' => 0, 'medium' => 0, 'low' => 0];
foreach ($findings as $f) {
    $worst = 'low';
    foreach ($f['issues'] as $i) {
        $summary[$i['severity']]++;
        if (($i['severity'] === 'high') || ($i['severity'] === 'medium' && $worst === 'low')) $worst = $i['severity'];
    }
    echo "[$worst] {$f['file']} ({$f['size']} B)\n";
    foreach ($f['issues'] as $i) {
        echo "    - ({$i['severity']}) {$i['detail']}\n";
    }
    echo "\n";
}

echo str_repeat('-', 70) . "\n";
echo "Ringkasan: high={$summary['high']} medium={$summary['medium']} low={$summary['low']}\n";
echo "Catatan: tinggi-keparahan BUKAN pasti malicious. Verifikasi manual selalu diperlukan.\n";
