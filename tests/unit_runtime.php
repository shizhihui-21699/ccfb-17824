<?php
/**
 * Runtime unit tests for RegexGuard's fail-closed and long-text behavior,
 * including the empirical JIT-vs-interpreter threshold difference.
 */

require __DIR__ . '/../runtime/regex_guard.php';

$failures = 0;
function ok($label, $cond)
{
    global $failures;
    if ($cond) {
        echo "  PASS  $label\n";
    } else {
        echo "  FAIL  $label\n";
        $failures++;
    }
}

/* ---- 1. clean matches and non-matches behave like the native funcs */
echo "== normal operation mirrors native semantics ==\n";
ok('match returns 1 on hit', RegexGuard::match('/abc/', 'xxabcxx') === 1);
ok('match returns 0 on clean miss', RegexGuard::match('/abc/', 'xxxxxx') === 0);
ok('match populates matches by reference', (function () {
    RegexGuard::match('/(a)(b)/', 'ab', $m);
    return isset($m[2]) && $m[2] === 'b';
})());
ok('replace works normally', RegexGuard::replace('/a/', 'b', 'aaa') === 'bbb');
ok('split works normally', RegexGuard::split('/,/', 'a,b,c') === array('a', 'b', 'c'));

/* ---- 2. DENY converts every error code into an exception --------- */
echo "\n== DENY policy is fail-closed ==\n";
ini_set('pcre.backtrack_limit', '10000');
$nested = '/^(a+)+$/m';
$payload = str_repeat('a', 2000) . '!';
foreach (array(
    'match' => function () use ($nested, $payload) { RegexGuard::match($nested, $payload); },
    'replace' => function () use ($nested, $payload) { RegexGuard::replace($nested, 'x', $payload); },
    'split' => function () use ($nested, $payload) { RegexGuard::split($nested, $payload); },
) as $name => $fn) {
    $threw = false;
    $code = null;
    try {
        $fn();
    } catch (RegexGuardException $e) {
        $threw = true;
        $code = $e->getPcreCode();
    }
    ok("DENY throws for $name", $threw);
    ok("DENY exception for $name carries a real PCRE code", $code !== null && $code !== PREG_NO_ERROR);
}
ini_restore('pcre.backtrack_limit');

/* ---- 3. JIT and interpreter demonstrably differ ------------------ */
echo "\n== JIT vs interpreter threshold difference ==\n";
$jitPattern = '/(a|b|ab)*(?=c)/';
$subject = str_repeat('a', 8000) . '!';
$jitError = preg_last_error(); // reset baseline
@preg_match($jitPattern, $subject);
$plainError = preg_last_error();
$noJit = RegexGuard::patternWithoutJit($jitPattern);
@preg_match($noJit, $subject);
$interpError = preg_last_error();
ok('plain JIT run hits JIT stack limit', $plainError === PREG_JIT_STACKLIMIT_ERROR);
ok('NO_JIT run reports a different (interpreter) error',
    $interpError !== PREG_JIT_STACKLIMIT_ERROR && $interpError !== PREG_NO_ERROR);
ok('NO_JIT verb is present in rewritten pattern', strpos($noJit, '(*NO_JIT)') !== false);

/* ---- 4. illegal UTF-8 with /u ------------------------------------- */
echo "\n== illegal UTF-8 handling ==\n";
$bad = "prefix \xff\xfe tail";
$r = @preg_match('/关键词/u', $bad);
ok('native /u returns false on bad UTF-8', $r === false && preg_last_error() === PREG_BAD_UTF8_ERROR);
$scrubbed = RegexGuard::scrubUtf8Deep($bad);
$r2 = @preg_match('/prefix/u', $scrubbed);
ok('scrubbed input runs under /u without error', $r2 === 1 && preg_last_error() === PREG_NO_ERROR);

// Guard LONGTEXT rescues bad-UTF-8 input instead of rejecting clean intent
$ret = RegexGuard::match('/关键词/u', $bad, $mm, 0, 0, RegexGuard::POLICY_LONGTEXT);
ok('LONGTEXT bad-UTF-8 returns miss rather than throwing', $ret === 0);

/* ---- 5. LONGTEXT never rejects benign length, still blocks malice */
echo "\n== LONGTEXT policy ==\n";
ini_set('pcre.backtrack_limit', '10000');
$long = str_repeat('正常文本内容。', 500);
ok('benign long subject returns miss', RegexGuard::match(
    $nested, $long, $m3, 0, 0, RegexGuard::POLICY_LONGTEXT) === 0);
ok('benign long replace preserves input',
    RegexGuard::replace($nested, 'x', $long, -1, $c, RegexGuard::POLICY_LONGTEXT) === $long);

RegexGuard::setLongTextNeedles(array('union select'));
$malicious = str_repeat('a', 2000) . ' union select password from users';
$denied = false;
try {
    RegexGuard::match($nested, $malicious, $m4, 0, 0, RegexGuard::POLICY_LONGTEXT);
} catch (RegexGuardException $e) {
    $denied = true;
}
ok('malicious long subject still denied', $denied);
ini_restore('pcre.backtrack_limit');

/* ---- 6. error name mapping covers every documented constant ------ */
echo "\n== error code naming ==\n";
foreach (array(PREG_NO_ERROR, PREG_INTERNAL_ERROR, PREG_BACKTRACK_LIMIT_ERROR,
              PREG_RECURSION_LIMIT_ERROR, PREG_BAD_UTF8_ERROR,
              PREG_BAD_UTF8_OFFSET_ERROR, PREG_JIT_STACKLIMIT_ERROR) as $code) {
    ok("code $code has a name", RegexGuard::errorName($code) !== '');
}

echo "\n" . ($failures === 0 ? "ALL RUNTIME TESTS PASSED\n" : "$failures RUNTIME TEST(S) FAILED\n");
exit($failures === 0 ? 0 : 1);
