<?php
/**
 * ExprParser - minimal, error-tolerant recursive-descent parser for the
 * PHP expression subset needed by the taint analysis.
 *
 * Every node carries [$from, $to) token-index spans so the rewriter can map
 * an analysis result back to exact source byte offsets. Constructs that are
 * irrelevant to the analysis (closures, array literals, complex variable
 * variables) are parsed as opaque "generic" nodes with correct spans.
 */

namespace RegexAudit;

class ExprNode
{
    public $kind;        // 'call', 'assign', 'ternary', 'binary', 'unary',
                         // 'variable', 'literal', 'array', 'closure', 'generic'
    public $from = 0;    // first token index
    public $to = 0;      // one past last token index
    public $name = null; // function/method/operator name
    public $args = array();      // ExprNode[] (calls)
    public $left = null;         // ExprNode (assign/binary/unary)
    public $right = null;        // ExprNode
    public $cond = null;         // ExprNode (ternary)
    public $ifTrue = null;       // ExprNode
    public $ifFalse = null;      // ExprNode
    public $isStaticCall = false;
    public $isMethodCall = false;
    public $isNamespacedName = false;
    public $varName = null;      // plain variable name without leading $
    public $rawText = null;
    public $elvis = false;       // true for ?:
    public $coalesce = false;    // true for ??
    public $assignOp = null;     // '=', '.=', etc.
    public $assignTargets = array(); // ExprNode[] of L-value targets

    public function __construct($kind)
    {
        $this->kind = $kind;
    }

    /**
     * Shallow copy. Nodes are mutable while a postfix chain rewrites an
     * atom in place into a call; assignment/binary parents must keep their
     * own stable child references, hence the clone.
     *
     * @return ExprNode
     */
    public function copy()
    {
        return clone $this;
    }
}

class ExprParser
{
    /** @var TokenStream */
    private $ts;
    private $n;

    /** @var array<string,integer> version-sensitive token id map */
    private static $tok = null;

    public function __construct(TokenStream $ts)
    {
        $this->ts = $ts;
        $this->n = count($ts->tokens);
        if (self::$tok === null) {
            self::$tok = Tokens::map();
        }
    }

    /**
     * Resolve a possibly-version-specific token id without touching an
     * undefined constant.
     *
     * @param string $name e.g. "T_FN"
     * @return integer
     */
    private static function tok($name)
    {
        if (self::$tok === null) {
            self::$tok = Tokens::map();
        }
        return isset(self::$tok[$name]) ? self::$tok[$name] : -1000;
    }

    public function stream()
    {
        return $this->ts;
    }

    /* -------------------------------------------------------------- *
     * Entry points                                                    *
     * -------------------------------------------------------------- */

    /**
     * Parse an expression starting at token index $i, stopping at one of
     * the stop tokens (handled by caller context: ';', ',', ')', ']', '}',
     * ':' at top level, T_CLOSE_TAG).
     *
     * @return array{0: ExprNode, 1: integer} node and next token index
     */
    public function parseExpression($i, array $stopAt = array())
    {
        $start = $i;
        list($node, $i) = $this->parseTernary($i, $stopAt);
        if ($node === null) {
            $node = new ExprNode('generic');
            $node->from = $start;
            $node->to = max($start + 1, $i);
            $node->rawText = $this->ts->sliceTokens($node->from, $node->to);
        }
        return array($node, $i);
    }

    /* -------------------------------------------------------------- *
     * Ternary / assignment (right associative)                        *
     * -------------------------------------------------------------- */

    private function parseTernary($i, array $stopAt)
    {
        $start = $i;
        list($left, $i) = $this->parseBinary($i, 0, $stopAt);
        if ($left === null) {
            return array(null, $i);
        }

        // Contract across parsers: $i is the index of the next *meaningful*
        // token. parseBinary already normalizes its return, but be defensive.
        $i = $this->nextM($i);
        $tok = $this->ts->at($i);
        if ($tok === null) {
            return array($left, $i);
        }

        // Assignment
        if ($tok->id === T_PLUS_EQUAL || $tok->id === T_MINUS_EQUAL
            || $tok->id === T_MUL_EQUAL || $tok->id === T_DIV_EQUAL
            || $tok->id === T_CONCAT_EQUAL || $tok->id === T_MOD_EQUAL
            || $tok->id === T_AND_EQUAL || $tok->id === T_OR_EQUAL
            || $tok->id === T_XOR_EQUAL || $tok->id === T_SL_EQUAL
            || $tok->id === T_SR_EQUAL || $tok->id === self::tok('T_COALESCE_EQUAL')
            || $tok->isPunct('=')) {
            $op = $tok->text;
            // $i is the operator index; RHS begins at the next meaningful token.
            list($rhs, $i) = $this->parseTernary($this->nextM($i + 1), $stopAt);
            $lhs = $left->copy();
            $node = new ExprNode('assign');
            $node->from = $lhs->from;
            $node->to = $rhs !== null ? $rhs->to : $i;
            $node->left = $lhs;
            $node->right = $rhs;
            $node->assignOp = $op;
            $node->assignTargets = $this->collectAssignTargets($lhs);
            return array($node, $i);
        }

        // Ternary
        if ($tok->id === self::tok('T_COALESCE')) {
            list($rhs, $i) = $this->parseTernary($this->nextM($i + 1), $stopAt);
            $node = new ExprNode('ternary');
            $node->from = $left->from;
            $node->to = $rhs !== null ? $rhs->to : $i;
            $node->cond = $left;
            $node->ifTrue = $left;
            $node->ifFalse = $rhs;
            $node->elvis = true;
            $node->coalesce = true;
            return array($node, $i);
        }
        if ($tok->isPunct('?')) {
            $afterQ = $this->nextM($i + 1);
            $mid = $this->ts->at($afterQ);
            if ($mid !== null && $mid->isPunct(':')) {
                // Elvis: a ?: b
                list($rhs, $i) = $this->parseTernary($this->nextM($afterQ + 1), $stopAt);
                $node = new ExprNode('ternary');
                $node->from = $left->from;
                $node->to = $rhs !== null ? $rhs->to : $i;
                $node->cond = $left;
                $node->ifTrue = $left;
                $node->ifFalse = $rhs;
                $node->elvis = true;
                return array($node, $i);
            }
            list($ifTrue, $i) = $this->parseTernary($this->nextM($i + 1), array(':') + $stopAt);
            $colon = $this->ts->at($this->nextM($i));
            if ($colon !== null && $colon->isPunct(':')) {
                $i = $this->nextM($i + 1);
            }
            list($ifFalse, $i) = $this->parseTernary($i, $stopAt);
            $node = new ExprNode('ternary');
            $node->from = $left->from;
            $node->to = $ifFalse !== null ? $ifFalse->to : $i;
            $node->cond = $left;
            $node->ifTrue = $ifTrue;
            $node->ifFalse = $ifFalse;
            return array($node, $i);
        }

        return array($left, $i);
    }

    /* -------------------------------------------------------------- *
     * Binary precedence climbing                                       *
     * -------------------------------------------------------------- */

    private function precedence($id, $text)
    {
        // Lower number = binds looser. Mirrors the PHP operator table.
        switch (true) {
            case $id === T_BOOLEAN_OR:
            case $id === T_LOGICAL_OR:
                return 1;
            case $id === T_BOOLEAN_AND:
            case $id === T_LOGICAL_AND:
                return 2;
            case $id === T_LOGICAL_XOR:
                return 3;
            case $text === '|':
                return 4;
            case $text === '&':
                return 5;
            case $text === '^':
                return 6;
            case $text === '.':
                return 7;
            case $text === '+' || $text === '-':
                return 8;
            case $text === '*' || $text === '/' || $text === '%':
                return 9;
            case $id === T_SL || $id === T_SR:
                return 10;
            case $id === T_IS_IDENTICAL || $id === T_IS_NOT_IDENTICAL
                || $id === T_IS_EQUAL || $id === T_IS_NOT_EQUAL
                || $text === '<' || $text === '>'
                || $id === T_IS_SMALLER_OR_EQUAL || $id === T_IS_GREATER_OR_EQUAL
                || $id === self::tok('T_SPACESHIP'):
                return 11;
            case $id === T_INSTANCEOF:
                return 12;
        }
        return 0;
    }

    private function parseBinary($i, $minPrec, array $stopAt)
    {
        list($left, $i) = $this->parseUnary($i, $stopAt);
        if ($left === null) {
            return array(null, $i);
        }
        while (true) {
            $tok = $this->meaningfulToken($i);
            if ($tok === null) {
                break;
            }
            if ($this->isStopToken($tok, $stopAt) || $tok->isPunct('?')
                || $tok->isPunct('=') || $tok->id === self::tok('T_COALESCE')
                || $this->isCompoundAssign($tok)) {
                break;
            }
            $prec = $this->precedence($tok->id, $tok->text);
            if ($prec === 0 || $prec < $minPrec) {
                break;
            }
            $op = $tok->text;
            $i = $this->nextM($i + 1);
            list($right, $i) = $this->parseBinary($i, $prec + 1, $stopAt);
            $node = new ExprNode('binary');
            $node->from = $left->from;
            $node->to = $right !== null ? $right->to : $i;
            $node->left = $left;
            $node->right = $right;
            $node->name = $op;
            $left = $node;
            // normalize: $i must name the next meaningful token index
            $i = $this->nextM($i);
        }
        return array($left, $this->nextM($i));
    }

    private function isCompoundAssign(Token $t)
    {
        return $t->id === T_PLUS_EQUAL || $t->id === T_MINUS_EQUAL
            || $t->id === T_MUL_EQUAL || $t->id === T_DIV_EQUAL
            || $t->id === T_CONCAT_EQUAL || $t->id === T_MOD_EQUAL
            || $t->id === T_AND_EQUAL || $t->id === T_OR_EQUAL
            || $t->id === T_XOR_EQUAL || $t->id === T_SL_EQUAL
            || $t->id === T_SR_EQUAL || $t->id === self::tok('T_COALESCE_EQUAL');
    }

    /* -------------------------------------------------------------- *
     * Unary                                                           *
     * -------------------------------------------------------------- */

    private function parseUnary($i, array $stopAt)
    {
        $start = $this->nextM($i);
        $tok = $this->meaningfulToken($start);
        if ($tok === null) {
            return array(null, $start);
        }
        if ($tok->isPunct('!') || $tok->isPunct('~')
            || $tok->isPunct('+') || $tok->isPunct('-')
            || $tok->id === T_BOOL_CAST || $tok->id === T_INT_CAST
            || $tok->id === T_DOUBLE_CAST || $tok->id === T_STRING_CAST
            || $tok->id === T_ARRAY_CAST || $tok->id === T_OBJECT_CAST
            || $tok->id === T_UNSET_CAST) {
            $i = $this->nextM($start + 1);
            list($operand, $i) = $this->parseUnary($i, $stopAt);
            $node = new ExprNode('unary');
            $node->from = $start;
            $node->to = $operand !== null ? $operand->to : $i;
            $node->name = $tok->text;
            $node->left = $operand;
            return array($node, $i);
        }
        if ($tok->id === T_LIST || $tok->id === T_ARRAY) {
            // list($a, $b) = ... handled as generic L-value atom
            list($node, $i) = $this->parseGenericAtom($start, $stopAt);
            return array($node, $i);
        }
        return $this->parsePostfix($start, $stopAt);
    }

    /* -------------------------------------------------------------- *
     * Atoms + postfix (calls, member access, array indexing)          *
     * -------------------------------------------------------------- */

    private function parsePostfix($i, array $stopAt)
    {
        $start = $i;
        list($node, $i) = $this->parseAtom($i, $stopAt);
        if ($node === null) {
            return array(null, $i);
        }
        while (true) {
            $tok = $this->meaningfulToken($i);
            if ($tok === null) {
                break;
            }
            // Statement boundaries are never part of a postfix chain.
            // A comma only terminates the chain at argument-list top level
            // (parseArgList handles its own commas), which it signals via
            // the stop list; an unlisted comma means we are inside args and
            // must not stop here.
            if ($this->isStopToken($tok, $stopAt) || $tok->isPunct(';')
                || $tok->isPunct('=') || $this->isCompoundAssign($tok)) {
                break;
            }
            if ($tok->isPunct('(')) {
                // Function/method call
                list($args, $i) = $this->parseArgList($i + 1);
                $call = new ExprNode('call');
                $call->from = $node->from;
                $call->to = $i;
                $call->left = $node;
                $call->args = $args;
                $this->describeCallee($node, $call);
                $node = $call;
                continue;
            }
            if ($tok->isPunct('[')) {
                $close = $this->matchBracket($i, '[', ']');
                $node->to = $close + 1;
                $i = $close + 1;
                continue;
            }
            if ($tok->isPunct('{')) {
                $close = $this->matchBracket($i, '{', '}');
                $node->to = $close + 1;
                $i = $close + 1;
                continue;
            }
            if ($tok->id === T_OBJECT_OPERATOR || $tok->id === self::tok('T_NULLSAFE_OBJECT_OPERATOR')) {
                $i = $this->nextM($i + 1);
                $nameTok = $this->meaningfulToken($i);
                if ($nameTok !== null) {
                    $i = $nameTok->id === T_VARIABLE ? $i + 1 : $this->nextM($i + 1);
                    $node->to = $i;
                    $node->kind = 'generic';
                    $node->rawText = $this->ts->sliceTokens($node->from, $i);
                    $node->isMethodCall = true;
                }
                continue;
            }
            if ($tok->id === T_DOUBLE_COLON) {
                $i = $this->nextM($i + 1);
                $nameTok = $this->meaningfulToken($i);
                if ($nameTok !== null) {
                    $i = $this->nextM($i + 1);
                    $node->to = $i;
                    // Preserve the full Class::method text and remember this
                    // is a static member access rather than a plain function.
                    $node->kind = 'generic';
                    $node->rawText = $this->ts->sliceTokens($node->from, $i);
                    $node->isStaticCall = true;
                }
                continue;
            }
            break;
        }
        return array($node, $this->nextM($i));
    }

    private function describeCallee(ExprNode $callee, ExprNode $call)
    {
        // Static call (Class::method) or instance call ($obj->method): the
        // callee node already carries the member-access flags and full text.
        if ($callee->isStaticCall || $callee->isMethodCall) {
            $call->isStaticCall = $callee->isStaticCall;
            $call->isMethodCall = $callee->isMethodCall;
            $call->rawText = $callee->rawText;
            // derive just the method name for readability, if recoverable
            if (preg_match('/([A-Za-z_][A-Za-z0-9_]*)\s*$/', (string) $callee->rawText, $mm)) {
                $call->name = strtolower($mm[1]);
            } else {
                $call->name = $callee->rawText;
            }
            return;
        }
        if ($callee->kind === 'generic' && $callee->name !== null) {
            $call->name = $callee->name;
            $call->isNamespacedName = $callee->isNamespacedName;
            return;
        }
        if ($callee->kind === 'variable') {
            $call->name = '$' . $callee->varName;
            return;
        }
        $call->name = $callee->rawText;
    }

    private function parseAtom($i, array $stopAt)
    {
        $start = $this->nextM($i);
        $tok = $this->meaningfulToken($start);
        if ($tok === null) {
            return array(null, $start);
        }

        if ($tok->isPunct('(')) {
            $close = $this->matchBracket($start, '(', ')');
            list($inner, $next) = $this->parseExpression($start + 1, array(')'));
            if ($inner !== null) {
                $inner->from = $start;
                $inner->to = $close + 1;
            }
            return array($inner, $close + 1);
        }
        if ($tok->isPunct('[')) {
            $close = $this->matchBracket($start, '[', ']');
            $node = new ExprNode('array');
            $node->from = $start;
            $node->to = $close + 1;
            $node->rawText = $this->ts->sliceTokens($start, $close + 1);
            return array($node, $close + 1);
        }
        if ($tok->id === T_ARRAY) {
            $after = $this->nextM($start + 1);
            $paren = $this->meaningfulToken($after);
            if ($paren !== null && $paren->isPunct('(')) {
                $close = $this->matchBracket($after, '(', ')');
                $node = new ExprNode('array');
                $node->from = $start;
                $node->to = $close + 1;
                $node->rawText = $this->ts->sliceTokens($start, $close + 1);
                return array($node, $close + 1);
            }
        }
        if ($tok->id === T_FUNCTION || $tok->id === self::tok('T_FN')) {
            $end = $this->skipClosure($start);
            $node = new ExprNode('closure');
            $node->from = $start;
            $node->to = $end;
            $node->rawText = $this->ts->sliceTokens($start, $end);
            return array($node, $end);
        }
        if ($tok->id === T_VARIABLE) {
            $node = new ExprNode('variable');
            $node->from = $start;
            $node->to = $start + 1;
            $node->varName = ltrim($tok->text, '$');
            $node->rawText = $tok->text;
            return array($node, $start + 1);
        }
        if ($tok->id === T_CONSTANT_ENCAPSED_STRING
            || $tok->id === T_LNUMBER || $tok->id === T_DNUMBER
            || $tok->id === T_STRING) {
            $node = new ExprNode($tok->id === T_STRING ? 'generic' : 'literal');
            $node->from = $start;
            $node->to = $start + 1;
            if ($tok->id === T_STRING) {
                $node->name = strtolower($tok->text);
            }
            $node->rawText = $tok->text;
            return array($node, $start + 1);
        }
        if ($tok->id === T_NS_SEPARATOR
            || ($tok->id === self::tok('T_NAME_RELATIVE'))
            || ($tok->id === self::tok('T_NAME_QUALIFIED'))
            || ($tok->id === self::tok('T_NAME_FULLY_QUALIFIED'))) {
            // PHP 8 name tokens, plus manual namespace chains for older parsers
            $j = $start;
            while (true) {
                $t = $this->meaningfulToken($j);
                if ($t === null) {
                    break;
                }
                if ($t->id === T_NS_SEPARATOR || $t->id === self::tok('T_NAME_RELATIVE')
                    || $t->id === self::tok('T_NAME_QUALIFIED') || $t->id === self::tok('T_NAME_FULLY_QUALIFIED')
                    || $t->id === T_STRING) {
                    $j = $this->nextM($j + 1);
                    continue;
                }
                break;
            }
            $node = new ExprNode('generic');
            $node->from = $start;
            $node->to = $j;
            $node->isNamespacedName = true;
            $text = $this->ts->sliceTokens($start, $j);
            $node->rawText = $text;
            $node->name = ltrim(strtolower(preg_replace('/\\\\+/', '\\', $text)), '\\');
            return array($node, $j);
        }
        if ($tok->id === T_START_HEREDOC || $tok->id === self::tok('T_START_NOWDOC')
            || $tok->id === T_ENCAPSED_AND_WHITESPACE
            || $tok->id === T_CURLY_OPEN || $tok->id === T_DOLLAR_OPEN_CURLY_BRACES
            || $tok->id === T_CONSTANT_ENCAPSED_STRING) {
            return $this->parseGenericAtom($start, $stopAt);
        }
        if ($tok->id === T_ISSET || $tok->id === T_UNSET
            || $tok->id === T_EMPTY || $tok->id === T_EXIT
            || $tok->id === T_PRINT || $tok->id === T_INCLUDE
            || $tok->id === T_INCLUDE_ONCE || $tok->id === T_REQUIRE
            || $tok->id === T_REQUIRE_ONCE || $tok->id === T_EVAL
            || $tok->id === T_NEW || $tok->id === T_CLONE
            || $tok->id === T_YIELD || $tok->id === T_THROW) {
            return $this->parseGenericAtom($start, $stopAt);
        }
        if ($tok->id === T_STATIC) {
            // static function() {} closure or static property access
            $j = $this->nextM($start + 1);
            $next = $this->meaningfulToken($j);
            if ($next !== null && ($next->id === T_FUNCTION || $next->id === self::tok('T_FN'))) {
                $end = $this->skipClosure($j);
                $node = new ExprNode('closure');
                $node->from = $start;
                $node->to = $end;
                return array($node, $end);
            }
            return $this->parseGenericAtom($start, $stopAt);
        }
        // Unknown atom: consume one token and let recovery continue.
        $node = new ExprNode('generic');
        $node->from = $start;
        $node->to = $start + 1;
        $node->rawText = $tok->text;
        return array($node, $start + 1);
    }

    private function parseGenericAtom($start, array $stopAt)
    {
        // Consume a balanced construct (brackets/parens/braces) or until a stop.
        $i = $start;
        $depthP = 0;
        $depthB = 0;
        $depthC = 0;
        while ($i < $this->n) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct('(')) {
                $depthP++;
            } elseif ($t->isPunct(')')) {
                if ($depthP === 0) {
                    break;
                }
                $depthP--;
            } elseif ($t->isPunct('[')) {
                $depthB++;
            } elseif ($t->isPunct(']')) {
                if ($depthB === 0) {
                    break;
                }
                $depthB--;
            } elseif ($t->isPunct('{')) {
                $depthC++;
            } elseif ($t->isPunct('}')) {
                if ($depthC === 0) {
                    break;
                }
                $depthC--;
            } elseif ($depthP === 0 && $depthB === 0 && $depthC === 0
                && $this->isStopToken($t, $stopAt)) {
                break;
            }
            $i++;
        }
        $node = new ExprNode('generic');
        $node->from = $start;
        $node->to = $i;
        $node->rawText = $this->ts->sliceTokens($start, $i);
        return array($node, $i);
    }

    private function parseArgList($openParenIndex)
    {
        $args = array();
        $i = $openParenIndex;
        $depth = 1;
        $argStart = $i;
        while ($i < $this->n && $depth > 0) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct('(')) {
                $depth++;
                $i++;
                continue;
            }
            if ($t->isPunct(')')) {
                $depth--;
                if ($depth === 0) {
                    $meanStart = $this->ts->nextMeaningful($argStart);
                    if ($meanStart < $i) {
                        list($arg, ) = $this->parseExpression($argStart, array(')'));
                        if ($arg !== null) {
                            $args[] = $arg;
                        }
                    }
                    return array($args, $i + 1);
                }
                $i++;
                continue;
            }
            if ($t->isPunct(',') && $depth === 1) {
                $meanStart = $this->ts->nextMeaningful($argStart);
                if ($meanStart < $i) {
                    list($arg, ) = $this->parseExpression($argStart, array(','));
                    if ($arg !== null) {
                        $args[] = $arg;
                    }
                }
                $argStart = $i + 1;
            }
            $i++;
        }
        return array($args, $i);
    }

    /**
     * Skip over a closure expression starting at T_FUNCTION/T_FN/static,
     * returning the token index just past it (including a trailing use()
     * and body block).
     */
    public function skipClosure($i)
    {
        $n = $this->n;
        $sawBody = false;
        while ($i < $n) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct('{')) {
                return $this->matchBracket($i, '{', '}') + 1;
            }
            if ($t->id === T_DOUBLE_ARROW && !$sawBody) {
                // arrow fn: expression body follows, ends at , or ) or ;
                list($node, $next) = $this->parseTernary($i + 1, array(',', ')', ';', ']'));
                return $node !== null ? $node->to : $next;
            }
            $i++;
        }
        return $i;
    }

    /* -------------------------------------------------------------- *
     * Bracket matching and helpers                                    *
     * -------------------------------------------------------------- */

    /**
     * Given the index of an opening bracket token, return the index of its
     * matching close, respecting nesting, strings and closures.
     *
     * @param integer $i
     * @param string  $open
     * @param string  $close
     * @return integer index of close token, or last token index on mismatch
     */
    public function matchBracket($i, $open, $close)
    {
        $depth = 0;
        $n = $this->n;
        while ($i < $n) {
            $t = $this->ts->tokens[$i];
            if ($t->isPunct($open)) {
                $depth++;
            } elseif ($t->isPunct($close)) {
                $depth--;
                if ($depth === 0) {
                    return $i;
                }
            } elseif ($t->id === T_FUNCTION || $t->id === self::tok('T_FN')) {
                $i = $this->skipClosure($i);
                continue;
            }
            $i++;
        }
        return $n - 1;
    }

    private function meaningfulToken($i)
    {
        $j = $this->ts->nextMeaningful($i);
        return $j < $this->n ? $this->ts->tokens[$j] : null;
    }

    private function nextM($i)
    {
        return $this->ts->nextMeaningful($i);
    }

    private function isStopToken(Token $t, array $stopAt)
    {
        foreach ($stopAt as $stop) {
            if (is_int($stop) && $t->id === $stop) {
                return true;
            }
            if (is_string($stop) && $t->isPunct($stop)) {
                return true;
            }
        }
        return false;
    }

    private function collectAssignTargets(ExprNode $lhs)
    {
        if ($lhs->kind === 'array') {
            // Best effort: mark the whole destructuring as generic targets.
            return array($lhs);
        }
        return array($lhs);
    }
}
