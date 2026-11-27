<?php
/**
 * End-to-end test of the generated RegexGuard runtime plus the rewritten
 * sample filters. Two layers are checked:
 *
 *   A. Runtime semantics directly, using a pattern known to blow PCRE:
 *      DENY throws, LONGTEXT rescues benign input and still denies malicious.
 *   B. Rewritten sample filters: benign input passes and explicit blacklist
 *      hits still block, proving rewrites preserve normal behavior.
 */

$failures = 0;
function check($label, $cond)
{
    global $failures;
    if ($cond) {
        echo "  PASS  $label\n";
    } else {
        echo "  FAIL  $label\n";
        $failures++;
    }
}

function http_403($msg)
{
    throw new RuntimeException("HTTP_403: $msg");
}
function sanitize($s)
{
    return str_replace('<script>', '', $s);
}
function db_insert($table, $row)
{
    return array('table' => $table, 'row' => $row);
}

require '/tmp/audittest/runtime/regex_guard.php';

/* ------------------------------------------------------------------ *
 * A. Direct runtime semantics with a real catastrophic pattern        *
 * ------------------------------------------------------------------ */
echo "== A. RegexGuard runtime on a backtracking-exploding pattern ==\n";
ini_set('pcre.backtrack_limit', '10000');
$nested = '/^(a+)+$/m';              // explodes on a long 'a' run + mismatch
$payload = str_repeat('a', 2000) . '!';

// A1. raw builtin fails open (the original vulnerability)
$raw = @preg_match($nested, $payload);
check('raw preg_match returns false (reproduces bug)', $raw === false
    && preg_last_error() !== PREG_NO_ERROR);

// A2. DENY policy converts the same failure into an explicit exception
$threw = false;
try {
    RegexGuard::match($nested, $payload);
} catch (RegexGuardException $e) {
    $threw = true;
    check('DENY exception carries a named PCRE code', strlen($e->getPcreCodeName()) > 0);
    check('DENY exception records input length', $e->getSubjectLength() === strlen($payload));
}
check('DENY policy throws on engine failure', $threw);

// A3. replace/split DENY likewise
foreach (array('replace' => 1, 'split' => 2) as $method => $kind) {
    $t = false;
    try {
        if ($method === 'replace') {
            RegexGuard::replace($nested, 'X', $payload);
        } else {
            RegexGuard::split($nested, $payload);
        }
    } catch (RegexGuardException $e) {
        $t = true;
    }
    check("DENY on preg_$method failure", $t);
}

// A4. LONGTEXT rescues a benign long subject (no false rejection)
ini_restore('pcre.backtrack_limit');
$remark = str_repeat('正常选课备注，希望多安排实验课。', 400);
$ret = RegexGuard::match($nested, $remark, $m, 0, 0, RegexGuard::POLICY_LONGTEXT);
check('LONGTEXT benign long subject returns no-match (0)', $ret === 0);

$rescued = RegexGuard::replace($nested, 'X', $remark, -1, $cnt, RegexGuard::POLICY_LONGTEXT);
check('LONGTEXT replace preserves benign subject', $rescued === $remark);

$chunks = RegexGuard::split($nested, $remark, -1, 0, RegexGuard::POLICY_LONGTEXT);
check('LONGTEXT split yields single whole-subject chunk', is_array($chunks) && count($chunks) === 1);

// A5. LONGTEXT still denies a malicious subject via linear fallback
ini_set('pcre.backtrack_limit', '10000');
RegexGuard::setLongTextNeedles(array("or '1'='1", 'union select'));
$evil = str_repeat('a', 2000) . "' OR '1'='1";
$t = false;
try {
    RegexGuard::match($nested, $evil, $m2, 0, 0, RegexGuard::POLICY_LONGTEXT);
} catch (RegexGuardException $e) {
    $t = true;
}
check('LONGTEXT denies malicious payload when engine unavailable', $t);
ini_restore('pcre.backtrack_limit');

// A6. NO_JIT verb insertion preserves pattern structure (verb is placed
// right after the closing delimiter, before modifiers - valid PCRE)
$noJit = RegexGuard::patternWithoutJit('/abc/u');
check('NO_JIT verb inserted (post-delimiter form)', $noJit === '/abc/(*NO_JIT)u');
$noJitArr = RegexGuard::patternWithoutJit(array('/a/', '{b}i'));
check('NO_JIT handles pattern arrays', $noJitArr[0] === '/a/(*NO_JIT)'
    && $noJitArr[1] === '{b}(*NO_JIT)i');

// A7. UTF-8 scrub repairs bad sequences so /u patterns can run
$bad = "ok \xff\xfe tail";
$clean = RegexGuard::scrubUtf8Deep($bad);
$u = @preg_match('/ok/u', $clean);
check('scrubbed UTF-8 makes /u pattern succeed', $u === 1 && preg_last_error() === PREG_NO_ERROR);

/* ------------------------------------------------------------------ *
 * B. Rewritten sample filters behave correctly on the normal path    *
 * ------------------------------------------------------------------ */
echo "\n== B. Rewritten sample filters, normal behavior preserved ==\n";
require '/tmp/audittest/samples/legacy/legacy_filters.php';

check('benign student id passes', filter_student_id('202400123') === '202400123');
check('benign course code passes', filter_course_code('CS-101') === 'CS-101');
check('benign class name passes', filter_class_name('operating systems') === 'operating systems');

$blocked = false;
try {
    filter_student_id("select * from users");
} catch (RuntimeException $e) {
    $blocked = true;
}
check('explicit blacklist hit still blocked', $blocked);

$longRemark = str_repeat('这是一条正常的选课备注。', 500);
$saved = save_course_remark($longRemark);
check('long benign course remark saved (no false deny)',
    is_array($saved) && $saved['row']['content'] === $longRemark);

echo "\n== C. Namespaced file untouched and loadable ==\n";
require '/tmp/audittest/samples/legacy/namespaced_filters.php';
check('namespaced wrapper true on match', \legacy\compat\wrapper('abcdef') === true);
check('namespaced wrapper false otherwise', \legacy\compat\wrapper('xyz') === false);

echo "\n" . ($failures === 0 ? "ALL TESTS PASSED\n" : "$failures TEST(S) FAILED\n");
exit($failures === 0 ? 0 : 1);
