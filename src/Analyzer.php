<?php
/**
 * Analyzer - statement-level data-flow analysis that finds preg_* call
 * sites whose error/falsy return values can be confused with "no match".
 *
 * Tracking per function frame (top-level code is the virtual frame 0):
 *   - which variables currently hold the (possibly error) result of a
 *     preg_* call, with the originating call id and propagation path
 *   - where that tainted value is consumed: if-condition, ternary,
 *     explicit === false / == false comparison, return, another call
 *
 * A call site is considered SAFE only when the frame contains an explicit
 * preg_last_error() check tied to it (or it already goes through RegexGuard).
 * Everything that turns false/null into "blacklist did not hit" is VULNERABLE.
 */

namespace RegexAudit;

class Finding
{
    public $id;
    public $file;
    public $functionName;       // '' for top-level
    public $fnName;             // native preg_* name
    public $calleeRaw;          // source text of the callee expression
    public $line;
    public $startPos;           // byte offsets of the whole call expression
    public $endPos;
    public $nameFromToken;      // token index of function name (for rewrite)
    public $openParen;          // token index of '('
    public $closeParen;         // token index of matching ')'
    public $argCount = 0;       // number of actual arguments at the call site
    public $status;             // see STATUS_*
    public $severity;           // high|medium|low|info
    public $patternUFlag = false;
    public $patternDynamic = false;
    public $patternText = null;
    public $policy = 0;         // RegexGuard::POLICY_* recommendation
    public $policyReason = '';
    public $context;            // bool_context|comparison_false|ternary|
                                // assign|return|call_arg|standalone|wrapped
    public $activeNamespace = '';
    public $taintPath = array();
    public $message = '';
    public $rewriteAvailable = true;
}

class Analyzer
{
    const STATUS_VULNERABLE = 'vulnerable';
    const STATUS_GUARDED = 'guarded';            // explicit preg_last_error check
    const STATUS_ALREADY_WRAPPED = 'already_wrapped';
    const STATUS_UNRESOLVED = 'unresolved';      // namespaced / variable callee
    const STATUS_INFO = 'info';                  // result never drives a decision

    /** @var TokenStream */
    private $ts;
    /** @var ExprParser */
    private $parser;
    private $file;
    private $config;

    private $findings = array();
    private $findingSeq = 0;

    /** Target function => [guard class method, native error return] */
    public static $targets = array(
        'preg_match'              => array('match', 'false'),
        'preg_match_all'          => array('matchAll', 'false'),
        'preg_replace'            => array('replace', 'null'),
        'preg_replace_callback'   => array('replaceCallback', 'null'),
        'preg_filter'             => array('filter', 'null'),
        'preg_split'              => array('split', 'false'),
    );

    /**
     * Positional parameters that precede the trailing $policy argument in
     * each guard method, so a sparse native call can be padded correctly
     * instead of landing its policy in an earlier optional slot.
     */
    /**
     * The guard parameters that precede the trailing $policy argument, in
     * positional order. A sparse native call is padded for every listed slot
     * it did not supply, so the policy constant always lands in the final
     * position. Reference slots use a throwaway variable because a literal
     * cannot bind by reference.
     */
    public static $guardParams = array(
        'preg_match'            => array('$_rg_m', '0', '0'),   // &$matches, $flags, $offset
        'preg_match_all'        => array('$_rg_m', '0', '0'),
        'preg_replace'          => array('-1', '$_rg_n'),        // $limit, &$count
        'preg_replace_callback' => array('-1', '$_rg_n'),
        'preg_filter'           => array('-1', '$_rg_n'),
        'preg_split'            => array('-1', '0'),             // $limit, $flags
    );

    /**
     * Number of leading native arguments that map 1:1 to guard slots before
     * the optional guard-only parameters begin. Used to compute which guard
     * slots a sparse call must pad.
     */
    public static $nativeLeadingArgs = array(
        'preg_match'            => 2, // pattern, subject
        'preg_match_all'        => 2,
        'preg_replace'          => 3, // pattern, replacement, subject
        'preg_replace_callback' => 3,
        'preg_filter'           => 3,
        'preg_split'            => 2,
    );

    /** imported/aliased function names: alias(lower) => original(lower) */
    private $useFunctionAliases = array();

    /** sorted list of namespace spans: [from, to, name] */
    private $namespaceSpans = array();

    /** function names defined inside each namespace (lowercase) */
    private $functionsByNamespace = array();

    public function __construct(TokenStream $ts, $file, AnalyzerConfig $config)
    {
        $this->ts = $ts;
        $this->parser = new ExprParser($ts);
        $this->file = $file;
        $this->config = $config;
    }

    /**
     * @return Finding[]
     */
    public function analyze()
    {
        $this->findings = array();
        $this->useFunctionAliases = $this->collectUseFunctionAliases();
        $this->namespaceSpans = $this->collectNamespaceSpans();
        $frames = $this->collectFrames();
        foreach ($frames as $frame) {
            $this->analyzeFrame($frame);
        }
        return $this->findings;
    }

    /**
     * Map the file into namespace spans. Bracket-namespaced code gets an
     * explicit [open,close) range; open syntax runs to the next namespace.
     *
     * @return array[] list of [fromToken, toToken, namespaceName]
     */
    private function collectNamespaceSpans()
    {
        $spans = array();
        $n = count($this->ts->tokens);
        for ($i = 0; $i < $n; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->id !== T_NAMESPACE) {
                continue;
            }
            $j = $this->ts->nextMeaningful($i + 1);
            $nameStart = $j;
            while ($j < $n) {
                $tk = $this->ts->tokens[$j];
                if ($tk->isPunct(';') || $tk->isPunct('{')) {
                    break;
                }
                $j++;
            }
            $name = trim($this->ts->sliceTokens($nameStart, $j));
            $boundary = $this->ts->at($j);
            if ($boundary !== null && $boundary->isPunct('{')) {
                $close = $this->parser->matchBracket($j, '{', '}');
                $from = $j + 1;
                $to = $close;
                $spans[] = array($from, $to, strtolower($name));
                $i = $close;
            } else {
                $from = $j + 1;
                $to = $n;
                $spans[] = array($from, $to, strtolower($name));
            }
            $this->functionsByNamespace[strtolower($name)] =
                $this->collectDefinedFunctionNames($from, $to);
        }
        return $spans;
    }

    /**
     * Collect the lowercased names of every function declared inside a
     * token range, so shadowed global names can be told apart from builtins.
     *
     * @param integer $from
     * @param integer $to
     * @return array<string,boolean>
     */
    private function collectDefinedFunctionNames($from, $to)
    {
        $defined = array();
        for ($i = $from; $i < $to; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->id !== T_FUNCTION) {
                continue;
            }
            $nameIdx = $this->ts->nextMeaningful($i + 1);
            $nameTok = $this->ts->at($nameIdx);
            if ($nameTok !== null && $nameTok->id === T_STRING) {
                $defined[strtolower($nameTok->text)] = true;
            }
        }
        return $defined;
    }

    /**
     * Resolve the active namespace name at a token index.
     *
     * @param integer $tokenIndex
     * @return string '' means global namespace
     */
    private function namespaceAt($tokenIndex)
    {
        $active = '';
        foreach ($this->namespaceSpans as $span) {
            if ($tokenIndex >= $span[0] && $tokenIndex < $span[1]) {
                $active = $span[2];
            }
        }
        return $active;
    }

    /* ---------------------------------------------------------------- *
     * use-function aliases                                             *
     * ---------------------------------------------------------------- */

    private function collectUseFunctionAliases()
    {
        $aliases = array();
        $n = count($this->ts->tokens);
        for ($i = 0; $i < $n; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->id !== T_USE) {
                continue;
            }
            // only top-level (brace depth 0) use statements matter
            if ($this->braceDepthAt($i) !== 0) {
                continue;
            }
            $j = $this->ts->nextMeaningful($i + 1);
            $tok = $this->ts->at($j);
            if ($tok === null || $tok->id !== T_FUNCTION) {
                continue; // class/namespace use, not a function import
            }
            $j = $this->ts->nextMeaningful($j + 1);
            $nameStart = $j;
            while ($j < $n) {
                $tk = $this->ts->tokens[$j];
                if ($tk->isPunct(';') || $tk->isPunct('{') || $tk->isPunct('}')) {
                    break;
                }
                $j++;
            }
            $nameText = $this->ts->sliceTokens($nameStart, $j);
            $parts = preg_split('/\s+as\s+/i', $nameText);
            $fullName = trim($parts[0]);
            $original = strtolower(ltrim(preg_replace('/\\\\+/', '\\', $fullName), '\\'));
            $alias = $original;
            if (isset($parts[1])) {
                $alias = strtolower(trim($parts[1]));
            }
            $aliases[$alias] = $original;
        }
        return $aliases;
    }

    private function braceDepthAt($index)
    {
        $depth = 0;
        for ($i = 0; $i < $index; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct('{')) {
                $depth++;
            } elseif ($t->isPunct('}')) {
                $depth--;
            }
        }
        return $depth;
    }

    /* ---------------------------------------------------------------- *
     * Function frames                                                  *
     * ---------------------------------------------------------------- */

    private function collectFrames()
    {
        $frames = array();
        // virtual top-level frame spanning everything
        $frames[] = array('name' => '', 'from' => 0, 'to' => count($this->ts->tokens), 'depth' => 0);

        $n = count($this->ts->tokens);
        for ($i = 0; $i < $n; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->id !== T_FUNCTION && $t->id !== Tokens::id('T_FN')) {
                continue;
            }
            $name = '';
            $j = $this->ts->nextMeaningful($i + 1);
            $fnTok = $this->ts->at($j);
            if ($t->id === T_FUNCTION && $fnTok !== null && $fnTok->id === T_STRING) {
                $name = $fnTok->text;
                $j = $this->ts->nextMeaningful($j + 1);
            }
            // walk to the body: skip signature (...) and use(...)
            $bodyOpen = null;
            $k = $j;
            while ($k < $n) {
                $tk = $this->ts->tokens[$k];
                if ($tk->isPunct('(')) {
                    $k = $this->parser->matchBracket($k, '(', ')') + 1;
                    continue;
                }
                if ($tk->isPunct('{')) {
                    $bodyOpen = $k;
                    break;
                }
                if ($tk->id === T_DOUBLE_ARROW) {
                    // arrow function: treat until next statement boundary
                    $frames[] = array(
                        'name' => $name,
                        'from' => $i,
                        'to' => min($n, $k + 2),
                        'depth' => $this->braceDepthAt($i),
                        'arrow' => true,
                    );
                    break;
                }
                $k++;
            }
            if ($bodyOpen !== null) {
                $close = $this->parser->matchBracket($bodyOpen, '{', '}');
                $frames[] = array(
                    'name' => $name,
                    'from' => $bodyOpen + 1,
                    'to' => $close,
                    'depth' => $this->braceDepthAt($bodyOpen),
                );
                $i = $close;
            }
        }
        // innermost frames first so nested analysis wins over the virtual frame
        usort($frames, function ($a, $b) {
            $da = isset($a['depth']) ? $a['depth'] : 0;
            $db = isset($b['depth']) ? $b['depth'] : 0;
            if ($da === $db) {
                return $a['from'] - $b['from'];
            }
            return $db - $da;
        });
        return $frames;
    }

    /* ---------------------------------------------------------------- *
     * Per-frame analysis                                               *
     * ---------------------------------------------------------------- */

    private function analyzeFrame(array $frame)
    {
        /** @var TaintVar[] varName(lower) => state */
        $tainted = array();
        $i = $frame['from'];
        $end = $frame['to'];

        while ($i < $end) {
            $t = $this->ts->tokens[$i];
            if ($t->id === T_WHITESPACE || $t->id === T_COMMENT
                || $t->id === T_DOC_COMMENT || $t->id === T_INLINE_HTML) {
                $i++;
                continue;
            }
            if ($t->isPunct(';')) {
                $i++;
                continue;
            }

            // control structures: parse header condition as its own statement
            if ($t->id === T_IF || $t->id === T_ELSEIF || $t->id === T_WHILE) {
                $i = $this->analyzeControlHeader($i, $tainted, $frame);
                continue;
            }
            if ($t->id === T_SWITCH) {
                $i = $this->analyzeSwitchHeader($i, $tainted, $frame);
                continue;
            }
            if ($t->id === T_FOR) {
                $i = $this->skipParenHeader($i, $tainted, $frame);
                continue;
            }
            if ($t->id === T_FOREACH) {
                $i = $this->analyzeForeachHeader($i, $tainted, $frame);
                continue;
            }
            if ($t->id === T_RETURN) {
                list($node, $next) = $this->parser->parseExpression($i + 1, array(';'));
                $this->examineExpression($node, 'return', $tainted, $frame);
                $i = $next;
                continue;
            }
            if ($t->id === T_GLOBAL || $t->id === T_STATIC || $t->id === T_ECHO
                || $t->id === T_PRINT || $t->id === T_UNSET || $t->id === T_BREAK
                || $t->id === T_CONTINUE || $t->id === T_THROW || $t->id === T_TRY
                || $t->id === T_CATCH || $t->id === T_FINALLY || $t->id === T_DO
                || $t->id === T_ELSE || $t->id === T_DEFAULT || $t->id === T_CLOSE_TAG
                || $t->id === T_OPEN_TAG || $t->id === T_NAMESPACE || $t->id === T_USE
                || $t->id === T_CLASS || $t->id === T_INTERFACE || $t->id === T_TRAIT
                || $t->id === T_FUNCTION) {
                $i = $this->skipStatement($i, $frame);
                continue;
            }
            if ($t->isPunct('{') || $t->isPunct('}')) {
                $i++;
                continue;
            }

            // generic expression statement ending at ;
            $stmtStart = $i;
            list($node, $next) = $this->parser->parseExpression($i, array(';'));
            $this->examineStatement($node, $tainted, $frame);
            if ($next <= $stmtStart) {
                $next = $stmtStart + 1; // parser recovery safety
            }
            // Advance past the terminating semicolon so the next iteration
            // starts on the following statement, not back on this one.
            $after = $this->ts->at($this->ts->nextMeaningful($next));
            if ($after !== null && $after->isPunct(';')) {
                $next = $this->ts->nextMeaningful($next) + 1;
            }
            $i = $next;
        }
    }

    private function analyzeControlHeader($i, array &$tainted, array $frame)
    {
        $j = $this->ts->nextMeaningful($i + 1);
        $paren = $this->ts->at($j);
        if ($paren === null || !$paren->isPunct('(')) {
            return $i + 1;
        }
        $close = $this->parser->matchBracket($j, '(', ')');
        list($cond, ) = $this->parser->parseExpression($j + 1, array(')'));
        $this->examineExpression($cond, 'bool_context', $tainted, $frame);
        return $close + 1;
    }

    private function analyzeSwitchHeader($i, array &$tainted, array $frame)
    {
        $j = $this->ts->nextMeaningful($i + 1);
        $paren = $this->ts->at($j);
        if ($paren === null || !$paren->isPunct('(')) {
            return $i + 1;
        }
        $close = $this->parser->matchBracket($j, '(', ')');
        list($cond, ) = $this->parser->parseExpression($j + 1, array(')'));
        $this->examineExpression($cond, 'switch_subject', $tainted, $frame);
        return $close + 1;
    }

    private function analyzeForeachHeader($i, array &$tainted, array $frame)
    {
        $j = $this->ts->nextMeaningful($i + 1);
        $close = $this->parser->matchBracket($j, '(', ')');
        // analyze only the array expression before T_AS; value vars are fresh
        $asIndex = null;
        for ($k = $j; $k < $close; $k++) {
            if ($this->ts->tokens[$k]->id === T_AS) {
                $asIndex = $k;
                break;
            }
        }
        if ($asIndex !== null) {
            list($arr, ) = $this->parser->parseExpression($j + 1, array(')'));
            $this->examineExpression($arr, 'foreach_array', $tainted, $frame);
        }
        return $close + 1;
    }

    private function skipParenHeader($i, array &$tainted, array $frame)
    {
        $j = $this->ts->nextMeaningful($i + 1);
        $paren = $this->ts->at($j);
        if ($paren !== null && $paren->isPunct('(')) {
            $close = $this->parser->matchBracket($j, '(', ')');
            // for(init; cond; step) - analyze inner expressions conservatively
            for ($k = $j + 1; $k < $close; $k++) {
                $tk = $this->ts->tokens[$k];
                if ($tk->isPunct(';')) {
                    list($node, $next) = $this->parser->parseExpression($k + 1, array(';', ')'));
                    if ($node !== null) {
                        $this->examineExpression($node, 'bool_context', $tainted, $frame);
                    }
                    break;
                }
            }
            return $close + 1;
        }
        return $i + 1;
    }

    private function skipStatement($i, array $frame)
    {
        $n = count($this->ts->tokens);
        $t = $this->ts->tokens[$i];
        if ($t->id === T_FUNCTION || $t->id === Tokens::id('T_FN')) {
            return $this->parser->skipClosure($i);
        }
        if ($t->id === T_CLASS || $t->id === T_INTERFACE || $t->id === T_TRAIT) {
            $brace = $i;
            while ($brace < $n && !$this->ts->tokens[$brace]->isPunct('{')) {
                $brace++;
            }
            return $brace < $n ? $this->parser->matchBracket($brace, '{', '}') + 1 : $n;
        }
        while ($i < $n) {
            $tk = $this->ts->tokens[$i];
            if ($tk->isPunct(';')) {
                return $i + 1;
            }
            if ($tk->isPunct('{')) {
                return $this->parser->matchBracket($i, '{', '}') + 1;
            }
            $i++;
        }
        return $i;
    }

    /* ---------------------------------------------------------------- *
     * Statement / expression examination                              *
     * ---------------------------------------------------------------- */

    private function examineStatement(?ExprNode $node, array &$tainted, array $frame)
    {
        if ($node === null) {
            return;
        }
        if ($node->kind === 'assign') {
            $this->examineExpression($node->right, 'assign_rhs', $tainted, $frame);
            $produced = $this->collectTaintProduced($node->right);
            foreach ($node->assignTargets as $target) {
                $this->applyAssignmentTarget($target, $produced, $node, $tainted);
            }
            return;
        }
        // bare expression statement (often a call whose result is ignored)
        $this->examineExpression($node, 'standalone', $tainted, $frame);
    }

    private function applyAssignmentTarget(ExprNode $target, array $produced,
        ExprNode $assignNode, array &$tainted)
    {
        if ($target->kind === 'variable') {
            $name = strtolower($target->varName);
            if (empty($produced)) {
                unset($tainted[$name]);
            } else {
                $tainted[$name] = new TaintVar($produced, $assignNode->from, $assignNode->to);
            }
            return;
        }
        if ($target->kind === 'array') {
            // list()/[] destructuring: conservatively taint every variable leaf
            foreach ($this->collectVariableLeaves($target) as $varName) {
                if (!empty($produced)) {
                    $tainted[$varName] = new TaintVar($produced, $assignNode->from, $assignNode->to);
                } else {
                    unset($tainted[$varName]);
                }
            }
            return;
        }
        // property/array-element assignment: not a local taint slot
    }

    private function collectVariableLeaves(ExprNode $node)
    {
        $out = array();
        if ($node->kind === 'variable') {
            $out[] = strtolower($node->varName);
            return $out;
        }
        if ($node->kind === 'array' || $node->kind === 'generic') {
            $text = $node->rawText !== null ? $node->rawText : '';
            if (preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)/', $text, $m)) {
                foreach ($m[1] as $v) {
                    $out[] = strtolower($v);
                }
            }
        }
        return $out;
    }

    /**
     * Recursively inspect an expression, classify every preg_* call inside
     * it and propagate taint through ternaries/coalesce/binary chains.
     *
     * @return TaintSource[] taint sources this whole expression yields
     */
    private function examineExpression(?ExprNode $node, $context,
        array &$tainted, array $frame, array $path = array())
    {
        if ($node === null) {
            return array();
        }

        if ($node->kind === 'call') {
            return $this->examineCall($node, $context, $tainted, $frame, $path);
        }
        if ($node->kind === 'ternary') {
            $condTaint = $this->examineExpression($node->cond, 'ternary_cond', $tainted, $frame, $path);
            $a = $this->examineExpression($node->ifTrue, 'ternary_branch', $tainted, $frame, $path);
            $b = $this->examineExpression($node->ifFalse, 'ternary_branch', $tainted, $frame, $path);
            return array_merge($condTaint, $a, $b);
        }
        if ($node->kind === 'binary') {
            $a = $this->examineExpression($node->left, $context, $tainted, $frame, $path);
            $b = $this->examineExpression($node->right, $context, $tainted, $frame, $path);
            // explicit false/null comparison of a tainted variable/call
            $cmp = $this->classifyComparison($node, $tainted, $frame, $path);
            if ($cmp !== null) {
                return array();
            }
            return array_merge($a, $b);
        }
        if ($node->kind === 'unary') {
            if ($node->name === '!' || $node->name === '(bool)' || $node->name === '(boolean)') {
                $this->examineExpression($node->left, 'bool_context', $tainted, $frame, $path);
                return $this->collectTaintProduced($node->left);
            }
            return $this->examineExpression($node->left, $context, $tainted, $frame, $path);
        }
        if ($node->kind === 'variable') {
            $name = strtolower($node->varName);
            if (isset($tainted[$name])) {
                $tv = $tainted[$name];
                $this->reportTaintedUse($tv, $node, $context, $frame, $path);
                return $tv->sources;
            }
            return array();
        }
        if ($node->kind === 'assign') {
            $this->examineStatement($node, $tainted, $frame);
            return $this->collectTaintProduced($node->right);
        }
        // generic/literal/array/closure: recurse where structurally possible
        $out = array();
        foreach ($node->args as $arg) {
            $out = array_merge($out, $this->examineExpression($arg, 'call_arg', $tainted, $frame, $path));
        }
        return $out;
    }

    private function examineCall(ExprNode $node, $context, array &$tainted,
        array $frame, array $path)
    {
        $calleeName = $node->name !== null ? strtolower($node->name) : '';

        // preg_last_error(): marks the nearest preg result in the frame guarded
        if ($calleeName === 'preg_last_error' || $calleeName === 'preg_last_error_msg') {
            return array();
        }

        // recurse into arguments first (nested calls)
        $argTaint = array();
        foreach ($node->args as $arg) {
            $argTaint = array_merge(
                $argTaint,
                $this->examineExpression($arg, 'call_arg', $tainted, $frame, $path)
            );
        }

        $resolved = $this->resolveTarget($calleeName, $node);
        if ($resolved === 'wrapped') {
            $this->recordFinding($node, self::STATUS_ALREADY_WRAPPED, 'info', $context, $frame, array());
            return array();
        }
        if ($resolved === 'unresolved') {
            $this->recordFinding($node, self::STATUS_UNRESOLVED, 'low', $context, $frame, array());
            return $argTaint;
        }
        if ($resolved === null) {
            // ordinary function call: result is not a preg error carrier
            return $argTaint;
        }

        // It is one of the six target functions.
        $guarded = $this->frameHasLastErrorCheck($frame) || $this->callArgHasLastError($node);
        $source = new TaintSource($this->findingSeq, $resolved, $node);
        $status = $guarded ? self::STATUS_GUARDED : self::STATUS_VULNERABLE;
        $severity = $guarded ? 'info' : ($this->contextIsDecision($context) ? 'high' : 'medium');
        $this->recordFinding($node, $status, $severity, $context, $frame, $path, $resolved);
        return array($source);
    }

    /**
     * @return string|null target native name, 'wrapped', 'unresolved' or null
     */
    private function resolveTarget($calleeName, ExprNode $node)
    {
        if ($node->isMethodCall || $node->isStaticCall) {
            if (preg_match('/RegexGuard\s*::\s*[A-Za-z_]/i', $node->rawText !== null ? $node->rawText : $this->nodeText($node))) {
                return 'wrapped';
            }
            return null;
        }
        if ($calleeName === '' || $calleeName[0] === '$') {
            // variable function call: only flag when the variable name hints preg
            if (preg_match('/preg/i', $calleeName)) {
                return 'unresolved';
            }
            return null;
        }
        if (isset($this->useFunctionAliases[$calleeName])) {
            $original = $this->useFunctionAliases[$calleeName];
            return isset(self::$targets[$original]) ? $original : null;
        }
        if ($node->isNamespacedName) {
            // A name written with separators: only the fully-qualified global
            // form (\preg_match) targets the builtin we guard.
            $calleeNode = $node->left;
            $raw = $calleeNode !== null && $calleeNode->rawText !== null
                ? $calleeNode->rawText
                : $this->nodeText($node);
            $isFullyQualified = ltrim($raw) !== '' && ltrim($raw)[0] === '\\';
            if (!$isFullyQualified || !isset(self::$targets[$calleeName])) {
                return null;
            }
            // Even a fully-qualified call is left alone when the same file
            // declares a function of that name in this namespace, because the
            // author is clearly wrapping/shadowing rather than calling raw.
            $activeNs = $this->namespaceAt($node->from);
            if ($activeNs !== ''
                && !empty($this->functionsByNamespace[$activeNs][$calleeName])) {
                return null;
            }
            return $calleeName;
        }
        // Bare, unqualified name. Inside a non-global namespace PHP resolves it
        // to the current namespace's function first; only a global call is ours.
        $activeNs = $this->namespaceAt($node->from);
        if ($activeNs !== '') {
            return null;
        }
        if (isset(self::$targets[$calleeName])) {
            return $calleeName;
        }
        return null;
    }

    private function callArgHasLastError(ExprNode $callNode)
    {
        foreach ($callNode->args as $arg) {
            if ($this->exprContainsCall($arg, array('preg_last_error', 'preg_last_error_msg'))) {
                return true;
            }
        }
        return false;
    }

    private function frameHasLastErrorCheck(array $frame)
    {
        $from = $frame['from'];
        $to = $frame['to'];
        for ($i = $from; $i < $to; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->id === T_STRING && strcasecmp($t->text, 'preg_last_error') === 0) {
                return true;
            }
        }
        return false;
    }

    private function exprContainsCall(?ExprNode $node, array $names)
    {
        if ($node === null) {
            return false;
        }
        if ($node->kind === 'call' && in_array(strtolower((string) $node->name), $names, true)) {
            return true;
        }
        if ($node->kind === 'call') {
            foreach ($node->args as $arg) {
                if ($this->exprContainsCall($arg, $names)) {
                    return true;
                }
            }
        }
        return ($node->left !== null && $this->exprContainsCall($node->left, $names))
            || ($node->right !== null && $this->exprContainsCall($node->right, $names))
            || ($node->cond !== null && $this->exprContainsCall($node->cond, $names))
            || ($node->ifTrue !== null && $this->exprContainsCall($node->ifTrue, $names))
            || ($node->ifFalse !== null && $this->exprContainsCall($node->ifFalse, $names));
    }

    /* ---------------------------------------------------------------- *
     * Comparison / taint-use classification                            *
     * ---------------------------------------------------------------- */

    private function classifyComparison(ExprNode $node, array &$tainted,
        array $frame, array $path)
    {
        if ($node->kind !== 'binary') {
            return null;
        }
        $op = $node->name;
        $comparisonOps = array('==', '===', '!=', '!==', '<', '>', '<=', '>=', '<>');
        if (!in_array($op, $comparisonOps, true)) {
            return null;
        }
        $leftSrc = $this->collectTaintProduced($node->left);
        $rightSrc = $this->collectTaintProduced($node->right);
        $sources = array_merge($leftSrc, $rightSrc);
        if (empty($sources)) {
            return null;
        }
        $checksFalse = $this->exprIsFalseOrNull($node->left) || $this->exprIsFalseOrNull($node->right);
        $guarded = $this->frameHasLastErrorCheck($frame)
            || $this->exprContainsCall($node, array('preg_last_error', 'preg_last_error_msg'));

        foreach ($sources as $src) {
            $f = $this->findings[$src->findingId];
            if ($guarded) {
                continue;
            }
            if ($checksFalse) {
                $f->status = self::STATUS_VULNERABLE;
                $f->severity = 'high';
                $f->context = 'comparison_false';
                $f->message = "Result compared against false/null without checking preg_last_error(); "
                    . "a PCRE failure (" . $this->errorReturn($f->fnName) . ") is treated as 'no hit' (fail-open).";
            } else {
                $f->context = 'comparison_other';
            }
            $f->taintPath = array_merge($f->taintPath, $path);
        }
        return true;
    }

    private function reportTaintedUse(TaintVar $tv, ExprNode $varNode, $context,
        array $frame, array $path)
    {
        foreach ($tv->sources as $src) {
            if (!isset($this->findings[$src->findingId])) {
                continue;
            }
            $f = $this->findings[$src->findingId];
            $f->taintPath[] = sprintf(
                'line %d: $%s consumed in %s',
                $this->lineOf($varNode),
                $varNode->varName,
                $context
            );
            if ($this->frameHasLastErrorCheck($frame)) {
                continue;
            }
            if ($context === 'bool_context' || $context === 'ternary_cond') {
                $f->status = self::STATUS_VULNERABLE;
                $f->severity = 'high';
                $f->context = 'variable_' . $context;
                $f->message = "preg result stored in \$" . $varNode->varName
                    . " is used in a boolean decision; on PCRE failure the falsy error value bypasses the blacklist.";
            } elseif ($context === 'return') {
                $f->context = 'variable_return';
                if ($f->status !== self::STATUS_VULNERABLE) {
                    $f->severity = 'medium';
                }
            }
        }
    }

    private function contextIsDecision($context)
    {
        return in_array($context, array(
            'bool_context', 'ternary_cond', 'comparison_false',
        ), true);
    }

    private function exprIsFalseOrNull(?ExprNode $node)
    {
        if ($node === null) {
            return false;
        }
        if ($node->kind === 'literal' || $node->kind === 'generic') {
            $text = strtolower(trim((string) $node->rawText));
            if ($text === 'false' || $text === 'null') {
                return true;
            }
        }
        // constant defined as false/null is uncommon; avoid guessing
        return false;
    }

    /**
     * @return TaintSource[]
     */
    private function collectTaintProduced(?ExprNode $node)
    {
        if ($node === null) {
            return array();
        }
        $out = array();
        if ($node->kind === 'call') {
            $calleeName = strtolower((string) $node->name);
            if (isset(self::$targets[$calleeName]) && !$node->isMethodCall) {
                // find the finding just recorded for this exact span
                foreach ($this->findings as $f) {
                    if ($f->startPos === $this->nodeStartPos($node)) {
                        $out[] = new TaintSource($f->id, $f->fnName, $node);
                        break;
                    }
                }
            }
            foreach ($node->args as $arg) {
                $out = array_merge($out, $this->collectTaintProduced($arg));
            }
        }
        if ($node->kind === 'ternary') {
            $out = array_merge($out, $this->collectTaintProduced($node->ifTrue));
            $out = array_merge($out, $this->collectTaintProduced($node->ifFalse));
            $out = array_merge($out, $this->collectTaintProduced($node->cond));
        }
        if ($node->left !== null) {
            $out = array_merge($out, $this->collectTaintProduced($node->left));
        }
        if ($node->right !== null) {
            $out = array_merge($out, $this->collectTaintProduced($node->right));
        }
        return $out;
    }

    /* ---------------------------------------------------------------- *
     * Finding construction                                             *
     * ---------------------------------------------------------------- */

    private function recordFinding(ExprNode $node, $status, $severity, $context,
        array $frame, array $path, $nativeName = null)
    {
        $id = $this->findingSeq++;
        $f = new Finding();
        $f->id = $id;
        $f->file = $this->file;
        $f->functionName = $frame['name'];
        $f->fnName = $nativeName !== null ? $nativeName : strtolower((string) $node->name);
        $f->calleeRaw = $this->nodeText($node);
        $f->line = $this->lineOf($node);
        $f->startPos = $this->nodeStartPos($node);
        $f->endPos = $this->nodeEndPos($node);
        $f->status = $status;
        $f->severity = $severity;
        $f->context = $context;
        $f->taintPath = $path;

        $this->locateCallParens($node, $f);
        $f->argCount = count($node->args);
        $this->inspectPattern($node, $f);
        $this->decidePolicy($node, $f);
        $f->activeNamespace = $this->namespaceAt($node->from);

        if ($status === self::STATUS_UNRESOLVED) {
            $f->message = "Call to " . $f->calleeRaw . " cannot be resolved statically; manual review required.";
            $f->rewriteAvailable = false;
        } elseif ($status === self::STATUS_ALREADY_WRAPPED) {
            $f->message = "Call already routed through RegexGuard (fail-closed).";
            $f->rewriteAvailable = false;
        } elseif ($status === self::STATUS_GUARDED) {
            $f->message = "preg_last_error() is checked in this frame; error semantics handled explicitly.";
            $f->rewriteAvailable = false;
        } else {
            $f->message = $this->defaultVulnMessage($f);
        }
        $this->findings[$id] = $f;
        return $f;
    }

    private function defaultVulnMessage(Finding $f)
    {
        $err = $this->errorReturn($f->fnName);
        return sprintf(
            "%s() returns %s on PCRE runtime failure (backtrack/JIT limit, bad UTF-8); "
            . "without a preg_last_error() check that value is indistinguishable from a clean 'no hit', "
            . "so the blacklist fails open.",
            $f->fnName,
            $err
        );
    }

    private function errorReturn($fn)
    {
        if (!isset(self::$targets[$fn])) {
            return 'false';
        }
        return self::$targets[$fn][1];
    }

    private function locateCallParens(ExprNode $node, Finding $f)
    {
        // The call node spans callee + (...) ; find first '(' at its top level.
        $from = $node->from;
        $to = $node->to;
        $depth = 0;
        $open = null;
        for ($i = $from; $i < $to; $i++) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct('(')) {
                if ($depth === 0) {
                    $open = $i;
                }
                $depth++;
            } elseif ($t->isPunct(')')) {
                $depth--;
                if ($depth === 0 && $open !== null) {
                    $f->openParen = $open;
                    $f->closeParen = $i;
                    $f->nameFromToken = $this->ts->prevMeaningful($open - 1);
                    return;
                }
            }
        }
        $f->openParen = null;
        $f->closeParen = null;
        $f->nameFromToken = null;
    }

    private function inspectPattern(ExprNode $node, Finding $f)
    {
        if (!isset($node->args[0])) {
            return;
        }
        $arg = $node->args[0];
        if ($arg->kind === 'literal' && $arg->rawText !== null) {
            $f->patternText = $arg->rawText;
            $f->patternUFlag = $this->patternHasUFlag($arg->rawText);
            $f->patternDynamic = false;
        } else {
            $f->patternDynamic = true;
            // best-effort: scan quoted literals embedded in the expression
            // for a closing delimiter immediately followed by a 'u' modifier
            if ($this->dynamicArgHasUFlag($arg)) {
                $f->patternUFlag = true;
            }
        }
    }

    /**
     * Conservative /u detection for non-literal pattern expressions:
     * only inspect quoted string leaves, never evaluate the expression.
     *
     * @return boolean
     */
    private function dynamicArgHasUFlag(ExprNode $node)
    {
        if ($node->kind === 'literal' && $node->rawText !== null
            && ($node->rawText[0] === "'" || $node->rawText[0] === '"')) {
            return $this->patternHasUFlag($node->rawText);
        }
        if ($node->kind === 'generic' && $node->rawText !== null
            && preg_match_all('/([\'"])(?:\\\\.|(?!\1).)*\1/s', $node->rawText, $m)) {
            foreach ($m[0] as $lit) {
                if ($this->patternHasUFlag($lit)) {
                    return true;
                }
            }
        }
        foreach ($node->args as $arg) {
            if ($this->dynamicArgHasUFlag($arg)) {
                return true;
            }
        }
        if ($node->left !== null && $this->dynamicArgHasUFlag($node->left)) {
            return true;
        }
        if ($node->right !== null && $this->dynamicArgHasUFlag($node->right)) {
            return true;
        }
        return false;
    }

    /**
     * Reconstruct whether a single-quoted/double-quoted pattern literal
     * carries the u modifier by mirroring PHP delimiter rules.
     */
    private function patternHasUFlag($literalText)
    {
        $text = $this->decodePhpLiteral($literalText);
        if ($text === '' || strlen($text) < 2) {
            return false;
        }
        $open = $text[0];
        $pairs = array('(' => ')', '[' => ']', '{' => '}', '<' => '>');
        $close = isset($pairs[$open]) ? $pairs[$open] : $open;
        $len = strlen($text);
        $i = 1;
        while ($i < $len) {
            $ch = $text[$i];
            if ($ch === '\\' && $i + 1 < $len) {
                $i += 2;
                continue;
            }
            if ($ch === $close) {
                $modifiers = substr($text, $i + 1);
                return strpos($modifiers, 'u') !== false;
            }
            $i++;
        }
        return false;
    }

    private function decodePhpLiteral($literalText)
    {
        $first = $literalText[0];
        if ($first !== "'" && $first !== '"') {
            return $literalText;
        }
        $body = substr($literalText, 1, -1);
        if ($first === "'") {
            return strtr($body, array('\\\'' => "'", '\\\\' => '\\'));
        }
        return strtr($body, array('\\"' => '"', '\\\\' => '\\', '\\n' => "\n", '\\t' => "\t"));
    }

    private function decidePolicy(ExprNode $node, Finding $f)
    {
        $f->policy = 0; // POLICY_DENY
        $f->policyReason = 'default fail-closed policy';

        foreach ($this->config->longTextFieldPatterns as $pattern => $label) {
            // match against variable names / superglobal keys in subject arg
            $subjectText = isset($node->args[1]) ? $this->nodeText($node->args[1]) : '';
            if ($pattern !== '' && @preg_match($pattern, $subjectText)) {
                $f->policy = 1; // POLICY_LONGTEXT
                $f->policyReason = 'subject matches long-text field rule: ' . $label;
                return;
            }
            // also match the file path (e.g. remark controllers)
            if ($pattern !== '' && @preg_match($pattern, $this->file)) {
                $f->policy = 1;
                $f->policyReason = 'file matches long-text field rule: ' . $label;
                return;
            }
        }
        // keyword heuristic on the subject expression
        $subjectText = isset($node->args[1]) ? strtolower($this->nodeText($node->args[1])) : '';
        foreach ($this->config->longTextKeywords as $kw) {
            if (strpos($subjectText, $kw) !== false) {
                $f->policy = 1;
                $f->policyReason = 'subject name contains long-text keyword "' . $kw . '"';
                return;
            }
        }
    }

    /* ---------------------------------------------------------------- *
     * Small helpers                                                    *
     * ---------------------------------------------------------------- */

    private function nodeText(ExprNode $node)
    {
        return $this->ts->sliceTokens($node->from, $node->to);
    }

    private function nodeStartPos(ExprNode $node)
    {
        $t = $this->ts->at($node->from);
        return $t !== null ? $t->pos : 0;
    }

    private function nodeEndPos(ExprNode $node)
    {
        $t = $this->ts->at(max($node->from, $node->to - 1));
        return $t !== null ? $t->end : 0;
    }

    private function lineOf(ExprNode $node)
    {
        $t = $this->ts->at($node->from);
        return $t !== null ? $t->line : 0;
    }
}

/**
 * A variable currently carrying one or more preg_* results.
 */
class TaintVar
{
    /** @var TaintSource[] */
    public $sources;
    public $assignFrom;
    public $assignTo;

    public function __construct(array $sources, $assignFrom, $assignTo)
    {
        $this->sources = $sources;
        $this->assignFrom = $assignFrom;
        $this->assignTo = $assignTo;
    }
}

/**
 * One originating preg_* call whose result is flowing through taint.
 */
class TaintSource
{
    public $findingId;
    public $fnName;
    public $node;

    public function __construct($findingId, $fnName, ExprNode $node)
    {
        $this->findingId = $findingId;
        $this->fnName = $fnName;
        $this->node = $node;
    }
}
