#!/usr/bin/env php
<?php
/**
 * run_tests - executes the three test layers in order and aggregates
 * their exit codes. The e2e layer rewrites an isolated throwaway copy of
 * the samples, so the checked-in samples are never modified.
 */

$root = dirname(__DIR__);
$stages = array(
    array('unit_analyzer.php', 'Static analyzer unit tests'),
    array('unit_runtime.php', 'RegexGuard runtime unit tests'),
    array('e2e_rewritten.php', 'End-to-end rewrite + runtime tests'),
);

$php = PHP_BINARY;
$failed = 0;

foreach ($stages as $i => $stage) {
    list($script, $label) = $stage;
    echo str_repeat('=', 72) . "\n";
    echo "STAGE " . ($i + 1) . ": $label ($script)\n";
    echo str_repeat('=', 72) . "\n";
    $path = __DIR__ . '/' . $script;
    if ($script === 'e2e_rewritten.php') {
        // prepare an isolated rewrite target
        $target = '/tmp/audittest';
        passthru('rm -rf ' . escapeshellarg($target)
            . ' && mkdir -p ' . escapeshellarg($target)
            . ' && cp -R ' . escapeshellarg($root . '/samples') . ' ' . escapeshellarg($target . '/samples')
            . ' && cp -R ' . escapeshellarg($root . '/runtime') . ' ' . escapeshellarg($target . '/runtime'));
        passthru(escapeshellarg($php) . ' ' . escapeshellarg($root . '/bin/regex_audit.php')
            . ' fix ' . escapeshellarg($target . '/samples')
            . ' --runtime-path=../../runtime/regex_guard.php', $rc);
        if ($rc !== 0) {
            echo "rewrite preparation failed\n";
            $failed++;
            continue;
        }
    }
    passthru(escapeshellarg($php) . ' ' . escapeshellarg($path), $rc);
    if ($rc !== 0) {
        $failed++;
    }
    echo "\n";
}

echo str_repeat('=', 72) . "\n";
if ($failed === 0) {
    echo "ALL STAGES PASSED\n";
    exit(0);
}
echo "$failed STAGE(S) FAILED\n";
exit(1);
