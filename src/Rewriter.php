<?php
/**
 * Rewriter - turns vulnerable preg_* call sites into fail-closed
 * RegexGuard::* calls using byte-offset edits, and inserts the runtime
 * require_once once per file.
 *
 * Edits are applied from the end of the file backwards so earlier offsets
 * stay valid. Every rewritten file is backed up and re-audited; php -l is
 * run when a PHP binary is available.
 */

namespace RegexAudit;

class RewriteResult
{
    public $file;
    public $changed = false;
    public $rewritten = 0;
    public $skipped = 0;
    public $requireInserted = false;
    public $lintOk = null;      // null = not checked
    public $lintOutput = '';
    public $backupPath = null;
    public $reAuditFindings = array();
    public $errors = array();
}

class Rewriter
{
    /** @var AnalyzerConfig */
    private $config;

    public function __construct(AnalyzerConfig $config)
    {
        $this->config = $config;
    }

    /**
     * @param string    $path
     * @param string    $source
     * @param Finding[] $findings
     * @return RewriteResult
     */
    public function rewriteFile($path, $source, array $findings)
    {
        $result = new RewriteResult();
        $result->file = $path;

        $editable = array();
        foreach ($findings as $f) {
            if ($f->status !== Analyzer::STATUS_VULNERABLE) {
                $result->skipped++;
                continue;
            }
            if (!$f->rewriteAvailable || $f->nameFromToken === null || $f->closeParen === null) {
                $result->skipped++;
                $result->errors[] = "line {$f->line}: not safely rewritable, left untouched (manual review)";
                continue;
            }
            if ($this->config->policyFilter !== null
                && !in_array($f->policy, $this->config->policyFilter, true)) {
                $result->skipped++;
                continue;
            }
            $editable[] = $f;
        }

        if (empty($editable)) {
            return $result;
        }

        $ts = new TokenStream($source);
        $edits = array();

        // One edit per call: callee name replacement + policy argument.
        foreach ($editable as $f) {
            $method = Analyzer::$targets[$f->fnName][0];
            $nameTok = $ts->at($f->nameFromToken);
            if ($nameTok === null) {
                $result->errors[] = "line {$f->line}: token vanished during rewrite";
                continue;
            }
            // Inside a namespace the guard class must be fully qualified so
            // PHP does not resolve it to the current namespace.
            $guardPrefix = $f->activeNamespace !== '' ? '\\RegexGuard::' : 'RegexGuard::';
            // Strip a leading namespace separator: the guard is global.
            $nameStart = $nameTok->pos;
            if (isset($source[$nameStart - 1]) && $source[$nameStart - 1] === '\\'
                && ($f->nameFromToken === 0
                    || $this->tokenBeforeIsBackslash($ts, $f->nameFromToken))) {
                $nameStart -= 1;
            }
            $edits[] = new Edit($nameStart, $nameTok->end, $guardPrefix . $method);

            $closeTok = $ts->at($f->closeParen);
            if ($closeTok === null) {
                $result->errors[] = "line {$f->line}: closing paren vanished during rewrite";
                continue;
            }
            $policyClass = $f->activeNamespace !== '' ? '\\RegexGuard::' : 'RegexGuard::';
            $policyArg = $f->policy === 1
                ? $policyClass . 'POLICY_LONGTEXT'
                : $policyClass . 'POLICY_DENY';

            // Pad the optional guard slots that the native call did not
            // supply, so the policy constant always lands in the final
            // parameter. Native required arguments occupy the leading slots
            // 1:1; any argument beyond those already fills a guard slot.
            $guardParams = isset(Analyzer::$guardParams[$f->fnName])
                ? Analyzer::$guardParams[$f->fnName]
                : array();
            $leading = isset(Analyzer::$nativeLeadingArgs[$f->fnName])
                ? Analyzer::$nativeLeadingArgs[$f->fnName]
                : 0;
            // Guard slots already covered by actual call arguments.
            $filledSlots = max(0, $f->argCount - $leading);
            $insert = '';
            for ($k = $filledSlots; $k < count($guardParams); $k++) {
                $insert .= ', ' . $guardParams[$k];
            }
            if ($f->argCount > 0 || $insert !== '') {
                $insert .= ', ' . $policyArg;
            } else {
                $insert = $policyArg;
            }
            $edits[] = new Edit($closeTok->pos, $closeTok->pos, $insert);
            $result->rewritten++;
        }

        if ($result->rewritten === 0) {
            return $result;
        }

        // Runtime include, inserted before the first namespace declaration
        // or after <?php / after the declare block.
        $includeEdit = $this->buildIncludeEdit($source, $ts, $result);
        if ($includeEdit !== null) {
            $edits[] = $includeEdit;
        }

        $newSource = $this->applyEdits($source, $edits);
        if ($newSource === $source) {
            $result->errors[] = 'edits produced no textual change';
            return $result;
        }

        // Backup first.
        $backup = $path . '.bak';
        if (!@file_put_contents($backup, $source)) {
            $result->errors[] = "cannot write backup $backup";
            return $result;
        }
        $result->backupPath = $backup;

        if (@file_put_contents($path, $newSource) === false) {
            $result->errors[] = "cannot write $path";
            return $result;
        }
        $result->changed = true;

        // Re-audit the rewritten source.
        $reTs = new TokenStream($newSource);
        $reAnalyzer = new Analyzer($reTs, $path, $this->config);
        $result->reAuditFindings = $reAnalyzer->analyze();

        if ($this->config->lintAfterRewrite) {
            $this->lint($path, $result);
        }
        return $result;
    }

    private function tokenBeforeIsBackslash(TokenStream $ts, $index)
    {
        $j = $index - 1;
        while ($j >= 0) {
            $t = $ts->tokens[$j];
            if ($t->id === T_WHITESPACE || $t->id === T_COMMENT) {
                $j--;
                continue;
            }
            return $t->id === T_NS_SEPARATOR
                || ($t->id === ord('\\') && $t->text === '\\');
        }
        return false;
    }

    /**
     * Return the boundary character (';' or '{') that ends a namespace
     * declaration starting at the given T_NAMESPACE token index.
     *
     * @return string
     */
    private function namespaceBoundary(TokenStream $ts, $nsIndex)
    {
        $n = count($ts->tokens);
        for ($k = $nsIndex + 1; $k < $n; $k++) {
            $t = $ts->tokens[$k];
            if ($t->isPunct(';')) {
                return ';';
            }
            if ($t->isPunct('{')) {
                return '{';
            }
        }
        return ';';
    }

    private function buildIncludeEdit($source, TokenStream $ts, RewriteResult $result)
    {
        if (strpos($source, 'regex_guard.php') !== false
            || strpos($source, 'class RegexGuard') !== false) {
            return null; // already included, or this file defines the guard
        }

        $n = count($ts->tokens);
        $insertAt = null;

        // After the opening tag (skip shebang/declare).
        for ($i = 0; $i < $n; $i++) {
            $t = $ts->tokens[$i];
            if ($t->id === T_OPEN_TAG || $t->id === T_OPEN_TAG_WITH_ECHO) {
                $insertAt = $t->end;
                break;
            }
        }
        if ($insertAt === null) {
            return null;
        }
        // skip a leading declare(strict_types=...) / encoding block
        for ($i = 0; $i < $n; $i++) {
            $t = $ts->tokens[$i];
            if ($t->id === T_DECLARE) {
                $j = $ts->nextMeaningful($i + 1);
                $paren = $ts->at($j);
                if ($paren !== null && $paren->isPunct('(')) {
                    $close = (new ExprParser($ts))->matchBracket($j, '(', ')');
                    $semi = $ts->nextMeaningful($close + 1);
                    $semiTok = $ts->at($semi);
                    if ($semiTok !== null && $semiTok->isPunct(';')) {
                        $insertAt = max($insertAt, $semiTok->end);
                    }
                }
            }
        }

        // A require must not precede a namespace declaration. When the file
        // declares one, place the include immediately after the declaration
        // (after the ';', or just inside an enclosing '{').
        $hasGlobalCodeBeforeNamespace = false;
        $firstNsIndex = null;
        for ($i = 0; $i < $n; $i++) {
            $t = $ts->tokens[$i];
            if ($t->id !== T_NAMESPACE) {
                continue;
            }
            $firstNsIndex = $i;
            $k = $i + 1;
            while ($k < $n) {
                $tk = $ts->tokens[$k];
                if ($tk->isPunct(';')) {
                    $insertAt = $tk->end;
                    break;
                }
                if ($tk->isPunct('{')) {
                    $insertAt = $tk->end;
                    break;
                }
                $k++;
            }
            break;
        }

        // Open-syntax namespace (namespace X;) combined with any code before
        // it is illegal PHP. In that layout a top-level require cannot be
        // emitted safely, so leave include wiring to the project's autoloader.
        if ($firstNsIndex !== null) {
            $boundary = $this->namespaceBoundary($ts, $firstNsIndex);
            if ($boundary === ';') {
                for ($j = 0; $j < $firstNsIndex; $j++) {
                    $tj = $ts->tokens[$j];
                    if ($tj->id === T_FUNCTION || $tj->id === T_CLASS
                        || $tj->id === T_VARIABLE || $tj->id === T_ECHO
                        || $tj->isPunct(';')) {
                        $hasGlobalCodeBeforeNamespace = true;
                        break;
                    }
                }
            }
        }
        if ($hasGlobalCodeBeforeNamespace) {
            $result->requireInserted = false;
            $result->errors[] = 'file mixes global code with an open namespace; '
                . 'no require inserted - wire RegexGuard via the autoloader (or use --require-style=comment)';
            return null;
        }

        $rel = $this->config->runtimeRelativePath;
        $rel = str_replace("'", "\\'", $rel);
        if ($this->config->requireStyle === 'comment') {
            $block = "\n// RegexGuard runtime must be available, e.g. via autoload or:\n"
                . "// require_once __DIR__ . '/" . $rel . "';\n";
        } else {
            $block = "\nrequire_once __DIR__ . '/" . $rel . "';\n";
        }
        $result->requireInserted = true;
        return new Edit($insertAt, $insertAt, $block);
    }

    private function applyEdits($source, array $edits)
    {
        // Sort descending by start; for equal starts, longer replacement first.
        usort($edits, function (Edit $a, Edit $b) {
            if ($a->start === $b->start) {
                return $b->end - $a->end;
            }
            return $b->start - $a->start;
        });
        foreach ($edits as $edit) {
            $source = substr($source, 0, $edit->start)
                . $edit->text
                . substr($source, $edit->end);
        }
        return $source;
    }

    private function lint($path, RewriteResult $result)
    {
        $php = PHP_BINARY;
        if (!is_executable($php)) {
            $result->lintOk = null;
            return;
        }
        $cmd = escapeshellarg($php) . ' -l ' . escapeshellarg($path) . ' 2>&1';
        $output = array();
        $code = 0;
        exec($cmd, $output, $code);
        $result->lintOutput = implode("\n", $output);
        $result->lintOk = ($code === 0);
        if (!$result->lintOk) {
            $result->errors[] = 'php -l failed: ' . $result->lintOutput;
        }
    }
}

class Edit
{
    public $start;
    public $end;
    public $text;

    public function __construct($start, $end, $text)
    {
        $this->start = $start;
        $this->end = $end;
        $this->text = $text;
    }
}
