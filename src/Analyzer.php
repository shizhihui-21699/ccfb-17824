<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\Node;
use PhpParser\Node\Stmt;

/**
 * Lightweight reaching-definition analyzer for PCRE result values.
 *
 * It intentionally understands only the flow shapes relevant to this audit:
 * simple variables, assignments, ternaries, boolean operators, comparisons,
 * casts and common branch scopes. Unknown calls propagate argument taint
 * conservatively.
 */
final class Analyzer
{
    private int $nextId = 1;

    /** @var array<int, array<string, mixed>> */
    private array $calls = [];

    /** @var array<string, string> */
    private array $useAliases = [];

    /** @var list<string> */
    private array $denyFunctionPatterns;

    /**
     * @param list<string> $denyFunctionPatterns
     * @return array{findings: list<Finding>, calls: array<int, array<string, mixed>>}
     */
    public function analyze(array $ast, array $denyFunctionPatterns = []): array
    {
        $this->nextId = 1;
        $this->calls = [];
        $this->useAliases = $this->collectUseAliases($ast);
        $this->denyFunctionPatterns = $denyFunctionPatterns === []
            ? ['/^(deny|reject|abort|block|forbidden|bail|wp_die)$/i']
            : $denyFunctionPatterns;

        $env = new AnalysisEnv();
        $this->analyzeStmts($ast, $env);

        $findings = [];
        foreach ($this->calls as $record) {
            if ($record['sinks'] === []) {
                continue;
            }

            /** @var list<array<string, mixed>> $sinks */
            $sinks = $record['sinks'];
            $severity = 'low';
            foreach ($sinks as $sink) {
                $candidate = $this->severityForKind((string) $sink['kind']);
                $severity = $this->higherSeverity($severity, $candidate);
            }

            $primary = $sinks[0];
            foreach ($sinks as $sink) {
                // Prefer the terminal high-severity judgment so the trace shows
                // the full variable/ternary chain.
                if ($this->severityForKind((string) $sink['kind']) === 'high') {
                    $primary = $sink;
                }
            }

            $findings[] = new Finding(
                id: 'PA-' . $record['id'],
                function: $record['function'],
                call: $record['call'],
                line: $record['call']->getStartLine(),
                judgmentLine: (int) $primary['line'],
                severity: $severity,
                kind: (string) $primary['kind'],
                message: $this->messageFor((string) $record['function'], (string) $primary['kind']),
                trace: $this->buildTrace($record['function'], $primary),
                sinks: array_map(static function (array $sink): array {
                    return [
                        'kind' => $sink['kind'],
                        'line' => $sink['line'],
                        'description' => $sink['description'],
                        'trace' => $sink['trace'],
                    ];
                }, $sinks),
            );
        }

        usort($findings, static fn(Finding $a, Finding $b): int => $a->line <=> $b->line);

        return ['findings' => $findings, 'calls' => $this->calls];
    }

    /**
     * @param array<int, Taint> $taints
     */
    private function addSink(AnalysisEnv $env, array $taints, string $kind, Node $sinkNode, string $description): void
    {
        $line = $sinkNode->getStartLine();
        foreach ($taints as $taint) {
            if ($taint->preciseError || isset($env->guarded[$taint->id]) || !isset($this->calls[$taint->id])) {
                continue;
            }

            foreach ($this->calls[$taint->id]['sinks'] as $existing) {
                if ($existing['node'] === $sinkNode && $existing['kind'] === $kind) {
                    continue 2;
                }
            }

            $this->calls[$taint->id]['sinks'][] = [
                'kind' => $kind,
                'line' => $line,
                'description' => $description,
                'trace' => $taint->trace,
                'node' => $sinkNode,
            ];
        }
    }

    private function severityForKind(string $kind): string
    {
        return match ($kind) {
            'truthiness', 'loose-comparison', 'strict-result-comparison', 'cast-coercion' => 'high',
            'coalesce-sentinel', 'return-flow', 'output-flow' => 'medium',
            default => 'low',
        };
    }

    private function higherSeverity(string $a, string $b): string
    {
        $rank = ['low' => 1, 'medium' => 2, 'high' => 3];

        return ($rank[$b] ?? 1) > ($rank[$a] ?? 1) ? $b : $a;
    }

    private function messageFor(string $function, string $kind): string
    {
        $sentinel = PcreCatalog::sentinel($function);

        return match ($kind) {
            'truthiness' => "{$function}() can return {$sentinel} on PCRE error; boolean truthiness confuses that with no match.",
            'loose-comparison' => "Loose comparison treats the {$sentinel} error return like a legitimate zero/empty result.",
            'strict-result-comparison' => "Comparison to 0/1 or another result does not handle the {$sentinel} error return; check preg_last_error().",
            'cast-coercion' => "Casting the result coerces the {$sentinel} error return into a normal value.",
            'coalesce-sentinel' => "Null coalescing catches the error sentinel but neither checks preg_last_error() nor explicitly denies.",
            'return-flow' => "The unguarded PCRE result is returned, leaving the error/no-match decision to a caller.",
            'output-flow' => "The unguarded PCRE result flows to output or string conversion.",
            default => "The PCRE error sentinel is handled without an explicit preg_last_error() check.",
        };
    }

    /**
     * @param array<string, mixed> $sink
     * @return list<string>
     */
    private function buildTrace(string $function, array $sink): array
    {
        /** @var list<string> $trace */
        $trace = $sink['trace'] ?? [$function . '()'];
        $trace[] = (string) $sink['description'];

        return $trace;
    }

    /**
     * @param list<Node>|null $stmts
     */
    private function analyzeStmts(?array $stmts, AnalysisEnv $env): void
    {
        if ($stmts === null) {
            return;
        }

        foreach ($stmts as $stmt) {
            if ($stmt instanceof Stmt) {
                $this->analyzeStmt($stmt, $env);
            } elseif ($stmt instanceof Node\Expr) {
                $this->analyzeExpr($stmt, $env);
            }
        }
    }

    private function analyzeStmt(Stmt $stmt, AnalysisEnv $env): void
    {
        if ($stmt instanceof Stmt\If_) {
            $this->analyzeExpr($stmt->cond, $env, true);
            $guardIds = $this->detectGuardIds($stmt->cond, $env);
            if ($guardIds !== [] && $this->branchDenies($stmt->stmts)) {
                foreach ($guardIds as $id) {
                    $env->guarded[$id] = true;
                }
            }

            $then = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $then);
            $env->mergeBranch($then);

            $otherwise = $env->cloneForBranch();
            foreach ($stmt->elseifs as $elseIf) {
                $this->analyzeExpr($elseIf->cond, $otherwise, true);
                $ids = $this->detectGuardIds($elseIf->cond, $otherwise);
                if ($ids !== [] && $this->branchDenies($elseIf->stmts)) {
                    foreach ($ids as $id) {
                        $otherwise->guarded[$id] = true;
                    }
                }
                $branch = $otherwise->cloneForBranch();
                $this->analyzeStmts($elseIf->stmts, $branch);
                $otherwise->mergeBranch($branch);
            }
            if ($stmt->else !== null) {
                $elseBranch = $otherwise->cloneForBranch();
                $this->analyzeStmts($stmt->else->stmts, $elseBranch);
                $otherwise->mergeBranch($elseBranch);
            }
            $env->mergeBranch($otherwise);

            return;
        }

        if ($stmt instanceof Stmt\While_) {
            $this->analyzeExpr($stmt->cond, $env, true);
            $body = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $body);
            $env->mergeBranch($body);

            return;
        }

        if ($stmt instanceof Stmt\Do_) {
            $body = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $body);
            $env->mergeBranch($body);
            $this->analyzeExpr($stmt->cond, $env, true);

            return;
        }

        if ($stmt instanceof Stmt\For_) {
            foreach ($stmt->init as $expr) {
                $this->analyzeExpr($expr, $env);
            }
            foreach ($stmt->cond as $expr) {
                $this->analyzeExpr($expr, $env, true);
            }
            foreach ($stmt->loop as $expr) {
                $this->analyzeExpr($expr, $env);
            }
            $body = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $body);
            $env->mergeBranch($body);

            return;
        }

        if ($stmt instanceof Stmt\Foreach_) {
            $this->analyzeExpr($stmt->expr, $env);
            // Element taint tracking is intentionally not modeled.
            if ($stmt->valueVar instanceof Node\Expr\Variable && \is_string($stmt->valueVar->name)) {
                $env->vars[$stmt->valueVar->name] = [];
            }
            $body = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $body);
            $env->mergeBranch($body);

            return;
        }

        if ($stmt instanceof Stmt\Switch_) {
            $switchTaints = $this->analyzeExpr($stmt->cond, $env);
            foreach ($stmt->cases as $case) {
                $caseEnv = $env->cloneForBranch();
                if ($case->cond !== null) {
                    $caseTaints = $this->analyzeExpr($case->cond, $caseEnv);
                    // PHP switch uses loose comparison.
                    $this->addSink($env,
                        $this->mergeTaints($switchTaints, $caseTaints),
                        'loose-comparison',
                        $case,
                        'switch/case uses loose comparison against the PCRE result',
                    );
                }
                $this->analyzeStmts($case->stmts, $caseEnv);
                $env->mergeBranch($caseEnv);
            }

            return;
        }

        if ($stmt instanceof Stmt\TryCatch) {
            $try = $env->cloneForBranch();
            $this->analyzeStmts($stmt->stmts, $try);
            $env->mergeBranch($try);
            foreach ($stmt->catches as $catch) {
                $catchEnv = $env->cloneForBranch();
                $this->analyzeStmts($catch->stmts, $catchEnv);
                $env->mergeBranch($catchEnv);
            }
            if ($stmt->finally !== null) {
                $this->analyzeStmts($stmt->finally->stmts, $env);
            }

            return;
        }

        if ($stmt instanceof Stmt\Return_) {
            if ($stmt->expr !== null) {
                $taints = $this->analyzeExpr($stmt->expr, $env);
                $this->addSink($env,$taints, 'return-flow', $stmt, 'returned before an explicit PCRE error check');
            }

            return;
        }

        if ($stmt instanceof Stmt\Echo_) {
            foreach ($stmt->exprs as $expr) {
                $taints = $this->analyzeExpr($expr, $env);
                $this->addSink($env,$taints, 'output-flow', $expr, 'sent to echo/string output without an error check');
            }

            return;
        }

        if ($stmt instanceof Stmt\Expression) {
            $this->analyzeExpr($stmt->expr, $env);

            return;
        }

        if ($stmt instanceof Stmt\Function_ || $stmt instanceof Stmt\Method_) {
            $scope = new AnalysisEnv();
            $this->analyzeStmts($stmt->stmts, $scope);

            return;
        }

        if ($stmt instanceof Stmt\Namespace_) {
            $scope = new AnalysisEnv($env->vars, $env->guarded);
            $this->analyzeStmts($stmt->stmts, $scope);

            return;
        }

        $this->analyzeNodeChildren($stmt, $env);
    }

    private function analyzeNodeChildren(Node $node, AnalysisEnv $env): void
    {
        foreach ($node->getSubNodeNames() as $name) {
            $child = $node->$name;
            if ($child instanceof Node) {
                if ($child instanceof Stmt) {
                    $this->analyzeStmt($child, $env);
                } elseif ($child instanceof Node\Expr) {
                    $this->analyzeExpr($child, $env);
                } else {
                    $this->analyzeNodeChildren($child, $env);
                }
            } elseif (\is_array($child)) {
                foreach ($child as $item) {
                    if ($item instanceof Stmt) {
                        $this->analyzeStmt($item, $env);
                    } elseif ($item instanceof Node\Expr) {
                        $this->analyzeExpr($item, $env);
                    } elseif ($item instanceof Node) {
                        $this->analyzeNodeChildren($item, $env);
                    }
                }
            }
        }
    }

    /**
     * @return array<int, Taint>
     */
    private function analyzeExpr(Node $expr, AnalysisEnv $env, bool $judged = false): array
    {
        $taints = [];

        if ($expr instanceof Node\Expr\Variable && \is_string($expr->name)) {
            foreach ($env->vars[$expr->name] ?? [] as $taint) {
                $taints[$taint->id] = $taint->withStep('$' . $expr->name);
            }

            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\FuncCall) {
            if ($expr->name instanceof Node\Expr) {
                $this->analyzeExpr($expr->name, $env);
            }
            $argTaints = $this->analyzeArgs($expr->args, $env);

            if ($expr->name instanceof Node\Name) {
                $function = PcreCatalog::resolveCall($expr->name, $this->useAliases);
                if ($function !== null) {
                    $taint = $this->registerCall($function, $expr);
                    $env->lastPcreId = $taint->id;
                    $taints = [$taint->id => $taint];
                } elseif ($this->isLastErrorCall($expr->name)) {
                    $id = $env->lastPcreId;
                    if ($id !== null && isset($this->calls[$id])) {
                        $callNode = $this->calls[$id]['call'];
                        $taint = new Taint($id, 'preg_last_error', $callNode, ['preg_last_error()'], true);
                        $taints = [$id => $taint];
                    }
                } elseif ($this->isPrecisePredicate($expr->name)) {
                    foreach ($argTaints as $id => $taint) {
                        $taints[$id] = $taint->withStep((string) $expr->name . '()', true);
                    }
                } else {
                    // Conservative inter-procedural approximation: wrappers and
                    // coercions may still carry the sentinel into a decision.
                    $taints = $argTaints;
                }
            }

            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'function result tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\StaticCall) {
            if (isset($expr->var) && $expr->var instanceof Node\Expr) {
                $this->analyzeExpr($expr->var, $env);
            }
            if ($expr->name instanceof Node\Expr) {
                $this->analyzeExpr($expr->name, $env);
            }
            $taints = $this->analyzeArgs($expr->args, $env);
            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'method result tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\Assign) {
            $taints = $this->analyzeExpr($expr->expr, $env);
            $this->bindAssignmentTarget($expr->var, $taints, $env);

            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'assigned value tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\AssignOp) {
            $old = $this->assignmentTargetTaints($expr->var, $env);
            $rhs = $this->analyzeExpr($expr->expr, $env);
            $taints = $this->mergeTaints($old, $rhs);
            $this->bindAssignmentTarget($expr->var, $taints, $env);

            return $taints;
        }

        if ($expr instanceof Node\Expr\Ternary) {
            $conditionTaints = $this->analyzeExpr($expr->cond, $env, true);
            $ifTaints = $expr->if === null
                ? $conditionTaints
                : $this->analyzeExpr($expr->if, $env);
            $elseTaints = $this->analyzeExpr($expr->else, $env);

            // Include condition dependencies: even constants selected by the
            // ternary can carry a confused PCRE decision to a later sink.
            $merged = $this->mergeTaints($conditionTaints, $ifTaints, $elseTaints);
            $taints = [];
            foreach ($merged as $id => $taint) {
                $taints[$id] = $taint->withStep('ternary result');
            }
            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'ternary result tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\BinaryOp\Coalesce) {
            $left = $this->analyzeExpr($expr->left, $env);
            $right = $this->analyzeExpr($expr->right, $env);
            $this->addSink(
                $env,
                $left,
                'coalesce-sentinel',
                $expr,
                '?? handles an error sentinel without preg_last_error()/deny',
            );

            return $this->mergeTaints($left, $right);
        }

        if ($expr instanceof Node\Expr\BinaryOp\BooleanAnd
            || $expr instanceof Node\Expr\BinaryOp\BooleanOr
            || $expr instanceof Node\Expr\BinaryOp\LogicalAnd
            || $expr instanceof Node\Expr\BinaryOp\LogicalOr) {
            $this->analyzeExpr($expr->left, $env, true);
            $this->analyzeExpr($expr->right, $env, true);

            return [];
        }

        if ($expr instanceof Node\Expr\Empty_) {
            $taints = $this->analyzeExpr($expr->expr, $env);
            $this->addSink($env, $taints, 'truthiness', $expr, 'empty() cannot distinguish the PCRE error sentinel from zero/empty');

            return [];
        }

        if ($expr instanceof Node\Expr\BooleanNot) {
            $taints = $this->analyzeExpr($expr->expr, $env, true);
            // The operand sink is the meaningful one; keep no result taint.
            unset($taints);

            return [];
        }

        if ($expr instanceof Node\Expr\BinaryOp\Equal
            || $expr instanceof Node\Expr\BinaryOp\NotEqual
            || $expr instanceof Node\Expr\BinaryOp\Identical
            || $expr instanceof Node\Expr\BinaryOp\NotIdentical
            || $expr instanceof Node\Expr\BinaryOp\Greater
            || $expr instanceof Node\Expr\BinaryOp\GreaterOrEqual
            || $expr instanceof Node\Expr\BinaryOp\Smaller
            || $expr instanceof Node\Expr\BinaryOp\SmallerOrEqual
            || $expr instanceof Node\Expr\BinaryOp\Spaceship) {
            return $this->analyzeComparison($expr, $env);
        }

        if ($expr instanceof Node\Expr\Cast) {
            $taints = $this->analyzeExpr($expr->expr, $env);
            $this->addSink($env,$taints, 'cast-coercion', $expr, 'cast coerces the PCRE error sentinel');
            if ($judged) {
                $this->addSink($env,$taints, 'truthiness', $expr, 'cast result tested as boolean');
            }

            return $taints;
        }

        if ($expr instanceof Node\Expr\Array_) {
            foreach ($expr->items as $item) {
                if ($item instanceof Node\ArrayItem) {
                    if ($item->key !== null) {
                        $this->analyzeExpr($item->key, $env);
                    }
                    if ($item->value instanceof Node\Expr) {
                        $this->analyzeExpr($item->value, $env);
                    }
                }
            }

            return [];
        }

        if ($expr instanceof Node\Expr\ArrayDimFetch) {
            $base = $expr->var instanceof Node\Expr ? $this->analyzeExpr($expr->var, $env) : [];
            if ($expr->dim !== null) {
                $this->analyzeExpr($expr->dim, $env);
            }
            if ($judged) {
                $this->addSink($env,$base, 'truthiness', $expr, 'array element tested as boolean');
            }

            return $base;
        }

        if ($expr instanceof Node\Expr\Closure || $expr instanceof Node\Expr\ArrowFunction) {
            $scope = $env->cloneForBranch();
            if ($expr instanceof Node\Expr\Closure) {
                $this->analyzeStmts($expr->getStmts(), $scope);
            } else {
                $this->analyzeExpr($expr->expr, $scope, true);
            }

            return [];
        }

        if ($expr instanceof Node\Expr\Match_) {
            $this->analyzeExpr($expr->cond, $env);
            foreach ($expr->arms as $arm) {
                if ($arm->conds !== null) {
                    foreach ($arm->conds as $cond) {
                        $this->analyzeExpr($cond, $env);
                    }
                }
                $this->analyzeExpr($arm->body, $env, true);
            }

            return [];
        }

        // Generic expression traversal for New_, binary arithmetic, etc.
        foreach ($expr->getSubNodeNames() as $name) {
            $child = $expr->$name;
            if ($child instanceof Node\Expr) {
                $this->analyzeExpr($child, $env);
            } elseif ($child instanceof Node) {
                $this->analyzeNodeChildren($child, $env);
            } elseif (\is_array($child)) {
                $this->analyzeStmts($child, $env);
            }
        }

        if ($judged && $taints !== []) {
            $this->addSink($env,$taints, 'truthiness', $expr, 'tested as boolean');
        }

        return $taints;
    }

    /**
     * @param array<Node\Arg|Node\VariadicPlaceholder> $args
     * @return array<int, Taint>
     */
    private function analyzeArgs(array $args, AnalysisEnv $env): array
    {
        $merged = [];
        foreach ($args as $arg) {
            if ($arg instanceof Node\Arg && $arg->value instanceof Node\Expr) {
                $merged = $this->mergeTaints($merged, $this->analyzeExpr($arg->value, $env));
            }
        }

        return $merged;
    }

    /**
     * @param array<int, Taint> ...$sets
     * @return array<int, Taint>
     */
    private function mergeTaints(array ...$sets): array
    {
        $merged = [];
        foreach ($sets as $set) {
            foreach ($set as $id => $taint) {
                if (!isset($merged[$id])) {
                    $merged[$id] = $taint;
                    continue;
                }

                // If any path is still imprecise, the combined dependency is imprecise.
                if (!$taint->preciseError) {
                    $merged[$id] = $merged[$id]->withStep('', false);
                }
            }
        }

        return $merged;
    }

    /**
     * @param Node\Expr\BinaryOp $expr
     * @return array<int, Taint>
     */
    private function analyzeComparison(Node $expr, AnalysisEnv $env): array
    {
        /** @var Node\Expr $left */
        $left = $expr->left;
        /** @var Node\Expr $right */
        $right = $expr->right;
        $leftTaints = $this->analyzeExpr($left, $env);
        $rightTaints = $this->analyzeExpr($right, $env);
        $taints = $this->mergeTaints($leftTaints, $rightTaints);

        $isIdentical = $expr instanceof Node\Expr\BinaryOp\Identical
            || $expr instanceof Node\Expr\BinaryOp\NotIdentical;
        $isLoose = $expr instanceof Node\Expr\BinaryOp\Equal
            || $expr instanceof Node\Expr\BinaryOp\NotEqual;

        $hasLastError = $this->expressionIsLastErrorCall($left) || $this->expressionIsLastErrorCall($right);
        $hasNoErrorConstant = $this->expressionIsNoErrorValue($left) || $this->expressionIsNoErrorValue($right);

        if ($hasLastError) {
            // Link to the most recent PCRE call if the taint set did not already.
            if ($taints === [] && $env->lastPcreId !== null && isset($this->calls[$env->lastPcreId])) {
                $id = $env->lastPcreId;
                $callNode = $this->calls[$id]['call'];
                $taints[$id] = new Taint($id, 'preg_last_error', $callNode, ['preg_last_error()'], true);
            }
            foreach ($taints as $id => $taint) {
                $taints[$id] = $taint->withStep('preg_last_error comparison', true);
            }

            return $taints;
        }

        foreach ($taints as $id => $taint) {
            $sentinel = PcreCatalog::sentinel($taint->function);
            $againstExactSentinel = $this->expressionIsSentinel($left, $sentinel)
                || $this->expressionIsSentinel($right, $sentinel);

            if ($isIdentical && $againstExactSentinel) {
                $taints[$id] = $taint->withStep('exact ' . $sentinel . ' test', true);
                continue;
            }

            if ($taint->preciseError || isset($env->guarded[$id])) {
                continue;
            }

            if ($isLoose) {
                $this->addSink($env,
                    [$id => $taint],
                    'loose-comparison',
                    $expr,
                    'loose ==/!= cannot distinguish the ' . $sentinel . ' error from a normal empty/zero result',
                );
            } else {
                $this->addSink($env,
                    [$id => $taint],
                    'strict-result-comparison',
                    $expr,
                    'comparison does not explicitly handle the ' . $sentinel . ' error return',
                );
            }
        }

        return $taints;
    }

    /**
     * @param array<int, Taint> $taints
     */
    private function bindAssignmentTarget(Node\Expr $target, array $taints, AnalysisEnv $env): void
    {
        if ($target instanceof Node\Expr\Variable && \is_string($target->name)) {
            $env->vars[$target->name] = $taints;

            return;
        }

        if ($target instanceof Node\Expr\ArrayDimFetch
            && $target->var instanceof Node\Expr\Variable
            && \is_string($target->var->name)) {
            $existing = $env->vars[$target->var->name] ?? [];
            $env->vars[$target->var->name] = $this->mergeTaints($existing, $taints);
        }
    }

    /**
     * @return array<int, Taint>
     */
    private function assignmentTargetTaints(Node\Expr $target, AnalysisEnv $env): array
    {
        if ($target instanceof Node\Expr\Variable && \is_string($target->name)) {
            return $env->vars[$target->name] ?? [];
        }

        return [];
    }

    private function registerCall(string $function, Node\Expr\FuncCall $call): Taint
    {
        $id = $this->nextId++;
        $call->setAttribute('pregAuditId', $id);
        $this->calls[$id] = [
            'id' => $id,
            'function' => $function,
            'call' => $call,
            'sinks' => [],
        ];

        return new Taint($id, $function, $call, [$function . '()']);
    }

    /**
     * @return array<string, string>
     */
    private function collectUseAliases(array $ast): array
    {
        $aliases = [];
        $walk = static function (Node $node) use (&$walk, &$aliases): void {
            if ($node instanceof Stmt\Use_ && $node->type === Stmt\Use_::TYPE_FUNCTION) {
                foreach ($node->uses as $use) {
                    $last = strtolower($use->name->getLast());
                    if (isset(PcreCatalog::FUNCTIONS[$last])) {
                        $alias = $use->alias !== null ? strtolower($use->alias->name) : $last;
                        $aliases[$alias] = $last;
                    }
                }
            }
            if ($node instanceof Stmt\GroupUse && $node->type === Stmt\Use_::TYPE_FUNCTION) {
                foreach ($node->uses as $use) {
                    $last = strtolower($use->name->getLast());
                    if (isset(PcreCatalog::FUNCTIONS[$last])) {
                        $alias = $use->alias !== null ? strtolower($use->alias->name) : $last;
                        $aliases[$alias] = $last;
                    }
                }
            }

            foreach ($node->getSubNodeNames() as $name) {
                $child = $node->$name;
                if ($child instanceof Node) {
                    $walk($child);
                } elseif (\is_array($child)) {
                    foreach ($child as $item) {
                        if ($item instanceof Node) {
                            $walk($item);
                        }
                    }
                }
            }
        };

        foreach ($ast as $node) {
            if ($node instanceof Node) {
                $walk($node);
            }
        }

        return $aliases;
    }

    private function isLastErrorCall(Node\Name $name): bool
    {
        $last = strtolower($name->getLast());

        return $last === 'preg_last_error' || $last === 'preg_last_error_msg';
    }

    private function expressionIsLastErrorCall(Node $node): bool
    {
        return $node instanceof Node\Expr\FuncCall
            && $node->name instanceof Node\Name
            && $this->isLastErrorCall($node->name);
    }

    private function isPrecisePredicate(Node\Name $name): bool
    {
        static $predicates = ['is_null' => true, 'is_int' => true, 'is_integer' => true, 'is_array' => true, 'is_string' => true];
        $last = strtolower($name->getLast());

        return isset($predicates[$last]);
    }

    private function expressionIsNoErrorValue(Node $node): bool
    {
        if ($node instanceof Node\Scalar\LNumber && $node->value === 0) {
            return true;
        }

        return $node instanceof Node\Expr\ConstFetch
            && \in_array(strtolower($node->name->getLast()), ['preg_no_error', '0'], true);
    }

    private function expressionIsSentinel(Node $node, string $sentinel): bool
    {
        if (!$node instanceof Node\Expr\ConstFetch) {
            return false;
        }

        return strtolower($node->name->getLast()) === $sentinel;
    }

    /**
     * Find PCRE IDs explicitly tested by a guard condition.
     *
     * @return list<int>
     */
    private function detectGuardIds(Node $condition, AnalysisEnv $env): array
    {
        $ids = [];
        $walk = function (Node $node) use (&$walk, &$ids, $env): void {
            if ($node instanceof Node\Expr\FuncCall
                && $node->name instanceof Node\Name
                && $this->isLastErrorCall($node->name)
                && $env->lastPcreId !== null) {
                $ids[$env->lastPcreId] = true;
            }

            if ($node instanceof Node\Expr\BinaryOp) {
                $hasLastError = $this->expressionIsLastErrorCall($node->left)
                    || $this->expressionIsLastErrorCall($node->right);
                if ($hasLastError) {
                    if ($env->lastPcreId !== null) {
                        $ids[$env->lastPcreId] = true;
                    }
                }

                if ($node instanceof Node\Expr\BinaryOp\Identical
                    || $node instanceof Node\Expr\BinaryOp\NotIdentical) {
                    foreach ([$node->left, $node->right] as $side) {
                        if ($side instanceof Node\Expr\Variable && \is_string($side->name)) {
                            foreach ($env->vars[$side->name] ?? [] as $taint) {
                                $sentinel = PcreCatalog::sentinel($taint->function);
                                $other = $side === $node->left ? $node->right : $node->left;
                                if ($this->expressionIsSentinel($other, $sentinel)
                                    || $this->expressionIsNoErrorValue($other)
                                    || $this->expressionIsLastErrorCall($other)) {
                                    $ids[$taint->id] = true;
                                }
                            }
                        }

                        if ($side instanceof Node\Expr\FuncCall) {
                            $id = $side->getAttribute('pregAuditId');
                            if (\is_int($id)) {
                                $ids[$id] = true;
                            }
                        }
                    }
                }
            }

            foreach ($node->getSubNodeNames() as $name) {
                $child = $node->$name;
                if ($child instanceof Node) {
                    $walk($child);
                } elseif (\is_array($child)) {
                    foreach ($child as $item) {
                        if ($item instanceof Node) {
                            $walk($item);
                        }
                    }
                }
            }
        };

        $walk($condition);

        return array_map('intval', array_keys($ids));
    }

    /**
     * Does a branch unconditionally terminate or call a configured deny helper?
     *
     * @param list<Node>|null $stmts
     */
    private function branchDenies(?array $stmts): bool
    {
        if ($stmts === null) {
            return false;
        }

        foreach ($stmts as $stmt) {
            if ($stmt instanceof Stmt\Throw_
                || $stmt instanceof Stmt\Return_
                || $stmt instanceof Stmt\Exit_
                || ($stmt instanceof Stmt\Expression && (
                    $stmt->expr instanceof Node\Expr\Exit_
                    || $stmt->expr instanceof Node\Expr\Throw_
                ))) {
                return true;
            }

            if ($stmt instanceof Stmt\Expression && $stmt->expr instanceof Node\Expr\FuncCall) {
                if ($this->isDenyFunction($stmt->expr->name)) {
                    return true;
                }
            }

            if ($stmt instanceof Stmt\If_) {
                // A conservative common case: if/else both terminate.
                if ($this->branchDenies($stmt->stmts)
                    && $stmt->else !== null
                    && $this->branchDenies($stmt->else->stmts)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isDenyFunction(Node $name): bool
    {
        if (!$name instanceof Node\Name) {
            return false;
        }

        $candidate = strtolower($name->getLast());
        foreach ($this->denyFunctionPatterns as $pattern) {
            if (@preg_match($pattern, $candidate) === 1) {
                return true;
            }
        }

        return false;
    }
}
