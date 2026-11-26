<?php

declare(strict_types=1);

/**
 * Dependency-free integration tests:
 *   php tests/run.php
 */

require __DIR__ . '/../vendor/autoload.php';

use PregAudit\Analyzer;
use PregAudit\DenyPolicy;
use PregAudit\PhpParserService;
use PregAudit\PregErrorAuditor;

$root = \dirname(__DIR__);
$assertions = 0;
$failures = [];

function check(bool $condition, string $message): void
{
    global $assertions, $failures;
    $assertions++;
    if ($condition) {
        echo "  ok - {$message}\n";
    } else {
        $failures[] = $message;
        echo "  NOT OK - {$message}\n";
    }
}

/**
 * @param list<string> $command
 * @return array{code:int,out:string,err:string}
 */
function run_command(array $command, ?string $stdin = null, ?string $cwd = null): array
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $process = proc_open($command, $descriptors, $pipes, $cwd);
    if (!\is_resource($process)) {
        return ['code' => 127, 'out' => '', 'err' => 'cannot start process'];
    }

    if ($stdin !== null) {
        fwrite($pipes[0], $stdin);
    }
    fclose($pipes[0]);
    $out = (string) stream_get_contents($pipes[1]);
    $err = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);

    return ['code' => $code, 'out' => $out, 'err' => $err];
}

function parse_php_file(string $path): array
{
    $parser = new PhpParserService();
    $source = (string) file_get_contents($path);
    $parsed = $parser->parse($source);
    if ($parsed['ast'] === null) {
        throw new RuntimeException("parse failure in {$path}: " . implode('; ', $parsed['errors']));
    }

    return [$source, (new Analyzer())->analyze($parsed['ast']), $parsed];
}

function recursive_copy(string $source, string $destination): void
{
    if (is_file($source)) {
        @mkdir(\dirname($destination), 0777, true);
        copy($source, $destination);

        return;
    }

    @mkdir($destination, 0777, true);
    foreach (scandir($source) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        recursive_copy($source . '/' . $entry, $destination . '/' . $entry);
    }
}

echo "1. Static semantic detection\n";
[$source, $result] = parse_php_file($root . '/tests/fixtures/semantic_shapes.php');
$findings = $result['findings'];
check(\count($result['calls']) === 10, 'catalogues all ten PCRE call sites');
check(\count($findings) === 10, 'reports all ten unsafe result-semantics sites');
$json = json_encode(array_map(static fn($f) => $f->toArray('semantic_shapes.php'), $findings), JSON_THROW_ON_ERROR);
check(str_contains($json, '"function":"preg_match"'), 'detects preg_match');
check(str_contains($json, '"function":"preg_replace"'), 'detects preg_replace null sentinel');
check(str_contains($json, '"function":"preg_split"'), 'detects preg_split false sentinel');
check(str_contains($json, 'truthiness'), 'detects boolean truthiness confusion');
check(str_contains($json, 'loose-comparison'), 'detects loose comparison confusion');
check(str_contains($json, 'strict-result-comparison'), 'detects strict 0/1 comparison without error check');
check(str_contains($json, '$hit') && str_contains($json, '$first') && str_contains($json, '$verdict'), 'tracks variable-to-variable and ternary flow');
check(str_contains($json, 'ternary result'), 'records ternary propagation in trace');

[, $safeResult] = parse_php_file($root . '/tests/fixtures/already_safe.php');
$safeHigh = array_filter($safeResult['findings'], static fn($f) => $f->severity === 'high');
check($safeHigh === [], 'does not flag immediate sentinel + preg_last_error guards');

$edgeSource = <<<'PHP'
<?php
function pa_edge_shapes($s) {
    $m = preg_match('/x/', $s);
    if (empty($m)) { return 0; }
    for ($i = 0; $i < 3 && preg_match('/y/', $s); $i++) { echo $i; }
}
PHP;
$auditor = new PregErrorAuditor();
$edgeAudit = $auditor->auditSource($edgeSource);
check(\count($edgeAudit['findings']) === 2, 'detects empty() and && inside for-condition shapes');
$edgeFixed = $auditor->fixSource($edgeSource, ['deny_mode' => DenyPolicy::THROW]);
check($edgeFixed['remaining'] === [] && $edgeFixed['parse_errors'] === [], 'fixes edge shapes without parse errors');
check(str_contains($edgeFixed['source'], '\\preg_last_error() !== \\PREG_NO_ERROR'), 'edge rewrite inserts error-code guard');

echo "\n2. CLI rewriting, lint and idempotency\n";
$throwDir = sys_get_temp_dir() . '/preg-audit-throw-' . getmypid();
@mkdir($throwDir, 0777, true);
copy($root . '/tests/fixtures/semantic_shapes.php', $throwDir . '/semantic_shapes.php');
copy($root . '/tests/fixtures/already_safe.php', $throwDir . '/already_safe.php');

$fix = run_command([
    PHP_BINARY,
    $root . '/bin/preg-audit',
    'fix',
    $throwDir,
    '--deny=throw',
    '--json',
], null, $root);
check($fix['code'] === 0, 'fix command exits successfully');
$fixReport = json_decode($fix['out'], true);
check(\is_array($fixReport), 'fix command writes JSON');
check((int) ($fixReport['summary']['findings'] ?? -1) === 0, 'no findings remain after fixing');
check((int) ($fixReport['summary']['parse_errors'] ?? -1) === 0, 'all rewritten files parse');

foreach (glob($throwDir . '/*.php') ?: [] as $file) {
    $lint = run_command([PHP_BINARY, '-l', $file]);
    check($lint['code'] === 0, 'php -l accepts ' . basename($file));
    $fixedSource = (string) file_get_contents($file);
    if (basename($file) === 'semantic_shapes.php') {
        check(str_contains($fixedSource, '\\preg_last_error() !== \\PREG_NO_ERROR'), 'rewrite contains explicit last-error code check');
        check(substr_count($fixedSource, '\\preg_last_error() !== \\PREG_NO_ERROR') >= 10, 'every unsafe call receives a guard');
    }
}

$reaudit = run_command([PHP_BINARY, $root . '/bin/preg-audit', 'audit', $throwDir, '--json', '--fail-on=none']);
$reauditReport = json_decode($reaudit['out'], true);
check((int) ($reauditReport['summary']['findings'] ?? -1) === 0, 'second audit is clean (rewrite is idempotent)');

$refix = run_command([PHP_BINARY, $root . '/bin/preg-audit', 'fix', $throwDir, '--deny=throw', '--json']);
$refixReport = json_decode($refix['out'], true);
check((int) ($refixReport['summary']['fixed_files'] ?? -1) === 0, 'second fix changes no files');

echo "\n3. Fixed throw guards preserve normal long Chinese remarks\n";
$harness = $throwDir . '/harness.php';
file_put_contents($harness, <<<'PHP'
<?php
require $argv[1];
$long = str_repeat('这是一段正常的选课备注：高等数学周三第3-4节，地点三教201，含教材与分组实验要求。', 2500);
$want = [
    ['pa_direct_truthy', 'accepted'],
    ['pa_direct_loose_zero', 'accepted'],
    ['pa_strict_one', 'accepted'],
    ['pa_variable_ternary_chain', 'accepted'],
    ['pa_ternary_return', 'accepted'],
    ['pa_utf8_blacklist', 'accepted'],
];
foreach ($want as [$fn, $expected]) {
    $actual = $fn($long);
    echo "$fn=$actual length=" . mb_strlen($long, 'UTF-8') . "\n";
    if ($actual !== $expected) {
        fwrite(STDERR, "$fn returned $actual, expected $expected\n");
        exit(2);
    }
}
try {
    pa_utf8_blacklist("\xff\xfe invalid UTF-8");
    fwrite(STDERR, "invalid UTF-8 was not rejected\n");
    exit(3);
} catch (RuntimeException $e) {
    echo "invalid_utf8=rejected code=" . $e->getCode() . "\n";
}
PHP);

$jitProfiles = [
    'jit-off' => ['-d', 'opcache.enable_cli=0', '-d', 'opcache.jit=disable'],
    'jit-on' => ['-d', 'opcache.enable_cli=1', '-d', 'opcache.jit=tracing', '-d', 'opcache.jit_buffer_size=64M'],
];
foreach ($jitProfiles as $label => $ini) {
    $cmd = array_merge([PHP_BINARY], $ini, [$harness, $throwDir . '/semantic_shapes.php']);
    $run = run_command($cmd);
    check($run['code'] === 0, "long valid remark passes under {$label}");
    check(str_contains($run['out'], 'invalid_utf8=rejected code=4'), "invalid UTF-8 is denied under {$label}");
    if ($run['code'] !== 0) {
        echo $run['out'], $run['err'], "\n";
    }
}

echo "\n4. Exit policy and backtrack/JIT failure default-deny\n";
$exitDir = sys_get_temp_dir() . '/preg-audit-exit-' . getmypid();
@mkdir($exitDir, 0777, true);
copy($root . '/examples/legacy/jwxt.php', $exitDir . '/jwxt.php');
file_put_contents($exitDir . '/evil.php', <<<'PHP'
<?php
function pa_evil($input) {
    if (preg_match('/^(a+)+$/', $input)) {
        return 'hit';
    }
    return 'pass';
}
PHP);
$fixExit = run_command([PHP_BINARY, $root . '/bin/preg-audit', 'fix', $exitDir, '--deny=exit', '--json']);
check($fixExit['code'] === 0, 'exit-policy fixture fixes successfully');

$longRemark = str_repeat('学生选课备注：希望调整到周五晚间班，已核对先修课程和容量。', 3000);
foreach ($jitProfiles as $label => $ini) {
    $cmd = array_merge([PHP_BINARY], $ini, [$exitDir . '/jwxt.php', 'remark', '-']);
    $run = run_command($cmd, $longRemark);
    check($run['code'] === 0 && trim($run['out']) === 'accepted', "legacy long remark accepted under {$label}");

    $cmd = array_merge([PHP_BINARY], $ini, [$exitDir . '/jwxt.php', 'remark', '-']);
    $run = run_command($cmd, "\xff bad utf8");
    check($run['code'] === 1 && str_contains($run['out'], 'Request rejected'), "invalid UTF-8 exits denied under {$label}");

    $cmd = array_merge(
        [PHP_BINARY],
        $ini,
        ['-d', 'pcre.backtrack_limit=100', $exitDir . '/evil.php'],
    );
    // evil.php only defines a function; use -r style harness through stdin instead.
    $evilHarness = $exitDir . '/evil_harness.php';
    file_put_contents($evilHarness, "<?php require __DIR__.'/evil.php'; pa_evil(str_repeat('a', 25).'!');\n");
    $cmd = array_merge([PHP_BINARY], $ini, ['-d', 'pcre.backtrack_limit=100', $evilHarness]);
    $run = run_command($cmd);
    check($run['code'] === 1 && str_contains($run['out'] . $run['err'], 'Request rejected'), "backtrack failure exits denied under {$label}");
}

echo "\n5. Probe reports the actual PCRE error code rather than a length threshold\n";
$badUtf8 = $exitDir . '/bad-utf8.bin';
file_put_contents($badUtf8, "\xff\xfe");
$probe = run_command([PHP_BINARY, $root . '/bin/preg-audit-probe', '--jit=both', '--json', '/x/u', $badUtf8]);
check($probe['code'] === 1, 'probe exits non-zero for invalid UTF-8');
$probeRows = json_decode($probe['out'], true);
check(\is_array($probeRows) && \count($probeRows) === 2, 'probe returns JIT off/on rows');
$names = array_map(static fn($row) => $row['error_name'] ?? '', $probeRows ?: []);
check(\in_array('PREG_BAD_UTF8_ERROR', $names, true), 'probe identifies PREG_BAD_UTF8_ERROR');

echo "\n";
if ($failures !== []) {
    echo count($failures) . " FAILURE(S), {$assertions} assertion(s).\n";
    foreach ($failures as $failure) {
        echo " - {$failure}\n";
    }
    exit(1);
}

echo "All tests passed ({$assertions} assertions).\n";
