<?php
/**
 * Analyzer unit tests: feed focused code snippets and assert the exact
 * classification, taint context and policy decisions without touching disk.
 */

require __DIR__ . '/../src/Tokens.php';
require __DIR__ . '/../src/TokenStream.php';
require __DIR__ . '/../src/ExprParser.php';
require __DIR__ . '/../src/AnalyzerConfig.php';
require __DIR__ . '/../src/Analyzer.php';

use RegexAudit\Analyzer;
use RegexAudit\AnalyzerConfig;
use RegexAudit\TokenStream;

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

function analyzeSnippet($code, $file = 'snippet.php')
{
    $src = "<?php\n" . $code . "\n";
    $ts = new TokenStream($src);
    $an = new Analyzer($ts, $file, new AnalyzerConfig());
    return $an->analyze();
}

function first($findings)
{
    return isset($findings[0]) ? $findings[0] : null;
}

/* ---- 1. all six target functions are detected -------------------- */
echo "== target function coverage ==\n";
foreach (array('preg_match', 'preg_match_all', 'preg_replace',
              'preg_replace_callback', 'preg_filter', 'preg_split') as $fn) {
    $f = first(analyzeSnippet("function f(\$s){ return $fn('/a/', \$s); }"));
    ok("$fn detected as vulnerable", $f !== null && $f->fnName === $fn
        && $f->status === Analyzer::STATUS_VULNERABLE);
}

/* ---- 2. fail-open contexts ---------------------------------------- */
echo "\n== fail-open classification ==\n";
$f = first(analyzeSnippet("function f(\$s){ if (preg_match('/a/', \$s)) { die(); } }"));
ok('direct if condition => high', $f->severity === 'high' && $f->context === 'bool_context');

$f = first(analyzeSnippet("function f(\$s){\$h = preg_match('/a/', \$s); if (!\$h) { return \$s; }}"));
ok('variable then boolean => high', $f->context === 'variable_bool_context' && $f->severity === 'high');

$f = first(analyzeSnippet("function f(\$s){\$r = preg_match('/a/', \$s); return \$r === false ? 1 : 0;}"));
ok('=== false comparison tracked', $f !== null && $f->status === Analyzer::STATUS_VULNERABLE);

$f = first(analyzeSnippet("function f(\$s){ return preg_match('/a/', \$s) ? 1 : 0; }"));
ok('ternary condition detected', $f !== null && $f->status === Analyzer::STATUS_VULNERABLE);

/* ---- 3. boolean OR chain taints both operands -------------------- */
echo "\n== boolean chain propagation ==\n";
$findings = analyzeSnippet(
    "function f(\$s){\$a = preg_match('/a/', \$s); \$b = preg_match('/b/', \$s); if (\$a || \$b) { die(); }}"
);
ok('both OR operands flagged high', count($findings) === 2
    && $findings[0]->context === 'variable_bool_context'
    && $findings[1]->context === 'variable_bool_context');

/* ---- 4. guarded frames are safe and not rewritable --------------- */
echo "\n== explicit preg_last_error handling ==\n";
$findings = analyzeSnippet(
    "function f(\$s){\$r = preg_match('/a/', \$s); if (\$r === false) { "
    . "if (preg_last_error() !== PREG_NO_ERROR) { throw new Exception('x'); } } return \$r;}"
);
$f = first($findings);
ok('last-error check => guarded', $f->status === Analyzer::STATUS_GUARDED);
ok('guarded finding not rewritable', $f->rewriteAvailable === false);

/* ---- 5. false positives that must NOT fire ------------------------ */
echo "\n== false-positive suppression ==\n";
$findings = analyzeSnippet(
    "class C { function preg_match(\$p,\$s){ return 1; } "
    . "function f(\$s){ return \$this->preg_match('/a/', \$s); } }"
);
ok('method call same name ignored', empty($findings));

$findings = analyzeSnippet(
    "namespace app; function preg_match(\$p,\$s){ return \\preg_match(\$p,\$s); } "
    . "function w(\$s){ return preg_match('/a/', \$s); }"
);
ok('namespaced bare call ignored', empty($findings));

$findings = analyzeSnippet("function f(\$s){ return \$fn = 'preg_match'; \$fn('/a/', \$s); }");
ok('variable function call not treated as builtin', empty($findings));

$findings = analyzeSnippet("function f(\$s){ return strpos(\$s, 'a'); }");
ok('unrelated function ignored', empty($findings));

/* ---- 6. /u flag and dynamic pattern metadata --------------------- */
echo "\n== pattern metadata ==\n";
$f = first(analyzeSnippet("function f(\$s){ if (preg_match('/a/u', \$s)) { die(); } }"));
ok('/u modifier detected on literal', $f->patternUFlag === true);

$f = first(analyzeSnippet("function f(\$s,\$p){ if (preg_match(\$p, \$s)) { die(); } }"));
ok('variable pattern marked dynamic', $f->patternDynamic === true);

/* ---- 7. long-text policy selection -------------------------------- */
echo "\n== policy selection ==\n";
$f = first(analyzeSnippet("function f(\$remark){ if (preg_match('/x/', \$remark)) { die(); } }"));
ok('remark subject => LONGTEXT', $f->policy === 1);

$f = first(analyzeSnippet("function f(\$studentId){ if (preg_match('/x/', \$studentId)) { die(); } }"));
ok('id subject => DENY', $f->policy === 0);

$f = first(analyzeSnippet("function f(\$s){ if (preg_match('/x/', \$s)) { die(); } }", 'controllers/RemarkController.php'));
ok('remark file path => LONGTEXT', $f->policy === 1);

/* ---- 8. replace null / split false error-return messaging -------- */
echo "\n== error-return semantics in messages ==\n";
$f = first(analyzeSnippet("function f(\$s){ return preg_replace('/a/', 'b', \$s); }"));
ok('preg_replace message mentions null', stripos($f->message, 'null') !== false);
$f = first(analyzeSnippet("function f(\$s){ return preg_split('/a/', \$s); }"));
ok('preg_split message mentions false', stripos($f->message, 'false') !== false);

echo "\n" . ($failures === 0 ? "ALL UNIT TESTS PASSED\n" : "$failures UNIT TEST(S) FAILED\n");
exit($failures === 0 ? 0 : 1);
