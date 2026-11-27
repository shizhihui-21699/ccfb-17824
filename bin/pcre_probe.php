<?php
/**
 * pcre_probe - empirically demonstrates the failure semantics the audit
 * tool defends against. Kept fast and deterministic by bounding the
 * interpreter's backtrack limit; every assertion prints the exact PCRE
 * error code so the difference between JIT-stack exhaustion, interpreter
 * backtracking exhaustion and bad UTF-8 is observable.
 *
 * Usage: php pcre_probe.php
 */

require __DIR__ . '/../runtime/regex_guard.php';

function line($s = '')
{
    echo $s . "\n";
}

$errorNames = array(
    PREG_NO_ERROR => 'PREG_NO_ERROR',
    PREG_INTERNAL_ERROR => 'PREG_INTERNAL_ERROR',
    PREG_BACKTRACK_LIMIT_ERROR => 'PREG_BACKTRACK_LIMIT_ERROR',
    PREG_RECURSION_LIMIT_ERROR => 'PREG_RECURSION_LIMIT_ERROR',
    PREG_BAD_UTF8_ERROR => 'PREG_BAD_UTF8_ERROR',
    PREG_BAD_UTF8_OFFSET_ERROR => 'PREG_BAD_UTF8_OFFSET_ERROR',
    PREG_JIT_STACKLIMIT_ERROR => 'PREG_JIT_STACKLIMIT_ERROR',
);
$nameOf = function ($code) use ($errorNames) {
    return isset($errorNames[$code]) ? $errorNames[$code] : 'UNKNOWN(' . $code . ')';
};

line('== Live PCRE configuration ==');
foreach (array('pcre.backtrack_limit', 'pcre.recursion_limit', 'pcre.jit') as $key) {
    line(sprintf('  %-24s = %s', $key, var_export(ini_get($key), true)));
}
line('  PCRE_VERSION             = ' . PCRE_VERSION);
line('');

/* ------------------------------------------------------------------ *
 * 1. JIT stack exhaustion vs interpreter backtrack exhaustion.        *
 *                                                                     *
 * Two distinct error codes prove the two engines have different       *
 * failure thresholds. We cap the interpreter budget so each failing   *
 * call returns quickly instead of burning the default 1e6 budget.     *
 * ------------------------------------------------------------------ */

line('== 1. JIT vs interpreter failure thresholds (same payload family) ==');

// Pattern known to blow the JIT stack on long all-'a' input without a
// matching lookahead target.
$jitPattern = '/(a|b|ab)*(?=c)/';
$btPattern = '/^(a+)+$/m'; // reliable interpreter backtrack burner

// 1a. JIT path: default engine, growing input until JIT stack gives up.
$jitFailLen = null;
$jitFailCode = null;
for ($len = 1024; $len <= 65536; $len += 512) {
    $subject = str_repeat('a', $len) . '!';
    $r = @preg_match($jitPattern, $subject);
    $code = preg_last_error();
    if ($r === false && $code !== PREG_NO_ERROR) {
        $jitFailLen = $len;
        $jitFailCode = $code;
        break;
    }
}
line(sprintf(
    '  JIT engine        pattern %-18s fails at len ~%-6d error=%s',
    $jitPattern,
    $jitFailLen === null ? -1 : $jitFailLen,
    $jitFailCode === null ? 'n/a' : $nameOf($jitFailCode)
));

// 1b. Interpreter path: (*NO_JIT) verb + a small explicit budget.
$savedBt = ini_get('pcre.backtrack_limit');
ini_set('pcre.backtrack_limit', '10000');
$noJitBtPattern = RegexGuard::patternWithoutJit($btPattern);
$btFailLen = null;
$btFailCode = null;
for ($len = 16; $len <= 4096; $len *= 2) {
    $subject = str_repeat('a', $len) . '!';
    $r = @preg_match($noJitBtPattern, $subject);
    $code = preg_last_error();
    if ($r === false && $code !== PREG_NO_ERROR) {
        $btFailLen = $len;
        $btFailCode = $code;
        break;
    }
}
line(sprintf(
    '  interpreter       pattern %-18s fails at len ~%-6d error=%s (budget 10000)',
    $noJitBtPattern,
    $btFailLen === null ? -1 : $btFailLen,
    $btFailCode === null ? 'n/a' : $nameOf($btFailCode)
));

// 1c. Same pattern string through BOTH engines to show the threshold
//     difference directly, budget held constant.
$dual = '/(a|b|ab)*(?=c)/';
$dualNoJit = RegexGuard::patternWithoutJit($dual);
$probeLen = 8000;
$subject = str_repeat('a', $probeLen) . '!';
$rJit = @preg_match($dual, $subject);
$eJit = preg_last_error();
$rNoJit = @preg_match($dualNoJit, $subject);
$eNoJit = preg_last_error();
line(sprintf(
    '  len=%-6d  JIT: result=%-6s %-28s  interpreter(NO_JIT): result=%-6s %s',
    $probeLen,
    var_export($rJit, true),
    $nameOf($eJit),
    var_export($rNoJit, true),
    $nameOf($eNoJit)
));
if ($eJit !== $eNoJit) {
    line('  => different error codes at the SAME input length: a payload tuned to one engine');
    line('     can succeed on the other, so any single fixed threshold is insufficient.');
}
ini_set('pcre.backtrack_limit', $savedBt);
line('');

/* ------------------------------------------------------------------ *
 * 2. Illegal UTF-8 with /u => false + PREG_BAD_UTF8_ERROR             *
 * ------------------------------------------------------------------ */

line('== 2. /u modifier on illegal UTF-8 ==');
$badUtf8 = "valid prefix \xff\xfe\x80 invalid tail";
$r = @preg_match('/违禁词|敏感词/u', $badUtf8);
line(sprintf(
    '  preg_match(/.../u, malformed-utf8) = %s  error=%s',
    var_export($r, true),
    $nameOf(preg_last_error())
));
$r = @preg_match('/违禁词|敏感词/u', RegexGuard::scrubUtf8Deep($badUtf8));
line(sprintf(
    '  same input after scrubUtf8Deep()      = %s  error=%s',
    var_export($r, true),
    $nameOf(preg_last_error())
));
line('');

/* ------------------------------------------------------------------ *
 * 3. preg_replace null / preg_split false / callback / filter        *
 * ------------------------------------------------------------------ */

line('== 3. Error returns of the non-match family (budget forced low) ==');
ini_set('pcre.backtrack_limit', '10000');
$brokenSubject = str_repeat('a', 2000) . '!';

$rep = @preg_replace($btPattern, 'X', $brokenSubject);
line(sprintf(
    '  preg_replace()           = %s  error=%s  (null read as "nothing replaced" => injection passes)',
    var_export($rep, true),
    $nameOf(preg_last_error())
));

$parts = @preg_split($btPattern, $brokenSubject);
line(sprintf(
    '  preg_split()             = %s  error=%s',
    var_export($parts, true),
    $nameOf(preg_last_error())
));

$cb = @preg_replace_callback($btPattern, function ($m) {
    return 'X';
}, $brokenSubject);
line(sprintf(
    '  preg_replace_callback()  = %s  error=%s',
    var_export($cb, true),
    $nameOf(preg_last_error())
));

$f = @preg_filter($btPattern, 'X', $brokenSubject);
line(sprintf(
    '  preg_filter()            = %s  error=%s',
    var_export($f, true),
    $nameOf(preg_last_error())
));

$match = @preg_match($btPattern, $brokenSubject);
line(sprintf(
    '  preg_match()             = %s  error=%s  (false indistinguishable from a clean "no hit")',
    var_export($match, true),
    $nameOf(preg_last_error())
));
ini_set('pcre.backtrack_limit', $savedBt);
line('');

/* ------------------------------------------------------------------ *
 * 4. RegexGuard: DENY vs LONGTEXT on the same conditions              *
 * ------------------------------------------------------------------ */

line('== 4. RegexGuard fail-closed vs long-text rescue ==');
ini_set('pcre.backtrack_limit', '10000');

try {
    RegexGuard::match($btPattern, $brokenSubject);
    line('  DENY policy: NO EXCEPTION (unexpected!)');
} catch (RegexGuardException $e) {
    line(sprintf(
        '  DENY policy: threw %s (input=%d bytes) - default refusal, no bypass',
        $e->getPcreCodeName(),
        $e->getSubjectLength()
    ));
}

// Legit long course remark: benign content must survive even when the
// blacklist regex itself cannot complete.
$longRemark = str_repeat('本学期选课备注内容正常，希望课堂多一些案例讨论。', 300);
$blacklist = '/(drop\s+table|information_schema)+/i';
$ret = RegexGuard::match($blacklist, $longRemark, $m, 0, 0, RegexGuard::POLICY_LONGTEXT);
line(sprintf(
    '  LONGTEXT, %d-byte benign remark, blacklist hit = %d (length alone never rejects)',
    strlen($longRemark),
    $ret
));

// Malicious payload while the engine is unavailable: linear fallback denies.
RegexGuard::setLongTextNeedles(array("or '1'='1", 'union select', 'information_schema'));
$evil = str_repeat('a', 2000) . "' OR '1'='1";
try {
    $ret = RegexGuard::match($btPattern, $evil, $m2, 0, 0, RegexGuard::POLICY_LONGTEXT);
    line('  LONGTEXT on malicious payload: returned ' . var_export($ret, true) . ' (unexpected!)');
} catch (RegexGuardException $e) {
    line('  LONGTEXT on malicious payload: denied with ' . $e->getPcreCodeName());
}

// replace/split rescue preserves benign semantics
$rescued = RegexGuard::replace($btPattern, 'X', $longRemark, -1, $count, RegexGuard::POLICY_LONGTEXT);
line(sprintf(
    '  LONGTEXT preg_replace rescue preserves benign input: %s',
    $rescued === $longRemark ? 'yes' : 'no'
));
$chunks = RegexGuard::split($btPattern, $longRemark, -1, 0, RegexGuard::POLICY_LONGTEXT);
line(sprintf('  LONGTEXT preg_split rescue returns whole-subject chunk count = %d', count($chunks)));
ini_set('pcre.backtrack_limit', $savedBt);
line('');

line('== summary ==');
line('Every raw preg_* call above returned a falsy value legacy blacklist logic reads');
line('as "not blocked". RegexGuard turns the same conditions into an explicit exception');
line('(DENY) or semantics-preserving rescues plus a linear fallback (LONGTEXT).');
