<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\Node;
use PhpParser\Node\Stmt;

/**
 * Surgical source rewriter.
 *
 * One finding is rewritten per pass by FileProcessor. That keeps nested-call
 * offset handling simple: after each edit the file is parsed and analyzed again.
 */
final class Fixer
{
    /**
     * Rewrite the first fixable finding.
     *
     * @param list<Finding> $findings
     * @return array{source: string, strategy: string, finding: Finding}|null
     */
    public function fixFirst(string $source, array $findings, DenyPolicy $deny): ?array
    {
        foreach ($findings as $finding) {
            if (!$finding->fixable) {
                continue;
            }

            $call = $finding->call;
            $start = $call->getStartFilePos();
            $end = $call->getEndFilePos();
            if ($start < 0 || $end < $start || $end >= \strlen($source)) {
                continue;
            }

            $simple = $this->simpleAssignmentTarget($call);
            if ($simple !== null) {
                $newSource = $this->insertAfterSimpleAssignment($source, $call, $simple, $deny);
                if ($newSource !== null) {
                    return ['source' => $newSource, 'strategy' => 'assignment-guard', 'finding' => $finding];
                }
            }

            $target = $this->hoistTarget($call);
            if ($target !== null) {
                $newSource = $this->hoistAndGuard($source, $call, $target, $deny);
                if ($newSource !== null) {
                    return ['source' => $newSource, 'strategy' => 'hoisted-guard', 'finding' => $finding];
                }
            }

            $newSource = $this->expressionGuard($source, $call, $deny);

            return ['source' => $newSource, 'strategy' => 'expression-guard', 'finding' => $finding];
        }

        return null;
    }

    private function simpleAssignmentTarget(Node\Expr\FuncCall $call): ?Node\Expr\Variable
    {
        $parent = $call->getAttribute('parent');
        if (!$parent instanceof Node\Expr\Assign || $parent->expr !== $call) {
            return null;
        }

        if (!$parent->var instanceof Node\Expr\Variable || !\is_string($parent->var->name)) {
            return null;
        }

        $grandparent = $parent->getAttribute('parent');
        if (!$grandparent instanceof Stmt\Expression) {
            return null;
        }

        return $parent->var;
    }

    private function insertAfterSimpleAssignment(
        string $source,
        Node\Expr\FuncCall $call,
        Node\Expr\Variable $variable,
        DenyPolicy $deny,
    ): ?string {
        $statement = $variable->getAttribute('parent')?->getAttribute('parent');
        if (!$statement instanceof Stmt) {
            return null;
        }

        $insertAt = $statement->getEndFilePos() + 1;
        if ($insertAt <= 0 || $insertAt > \strlen($source)) {
            return null;
        }

        $eol = $this->eol($source);
        $indent = $this->indentAt($source, $statement->getStartFilePos());
        $varName = '$' . $variable->name;
        $sentinel = PcreCatalog::sentinel($this->functionName($call));
        $guardLines = $this->guardLines($varName, $sentinel, $deny);
        $insert = $eol . $this->indentBlock($guardLines, $indent, $eol);

        // End position includes the semicolon. If there is no line break after
        // it, add one so the closing brace does not run into following code.
        $next = $source[$insertAt] ?? '';
        if ($next !== "\n" && $next !== "\r") {
            $insert .= $eol;
        }

        return $this->applyEdits($source, [
            [$insertAt, $insertAt, $insert],
        ]);
    }

    private function hoistTarget(Node\Expr\FuncCall $call): ?Stmt
    {
        $node = $call;
        while (true) {
            $parent = $node->getAttribute('parent');
            if (!$parent instanceof Node) {
                return null;
            }

            // Moving a call outside a closure/arrow body changes when it runs.
            if ($parent instanceof Node\Expr\Closure || $parent instanceof Node\Expr\ArrowFunction) {
                return null;
            }

            if ($parent instanceof Stmt) {
                // Short-echo templates are echo-only; hoisting statements there
                // leaks PHP source into HTML. Use the expression guard instead.
                if ($parent instanceof Stmt\Echo_) {
                    return null;
                }

                if ($parent instanceof Stmt\ElseIf_ || $parent instanceof Stmt\Case_) {
                    return null;
                }

                // Loop conditions/increments must remain in the loop. Use the
                // expression-IIFE fallback for those.
                if ($parent instanceof Stmt\While_ && $this->nodeContains($parent->cond, $call)) {
                    return null;
                }
                if ($parent instanceof Stmt\Do_ && $this->nodeContains($parent->cond, $call)) {
                    return null;
                }
                if ($parent instanceof Stmt\For_) {
                    foreach ($parent->cond as $cond) {
                        if ($this->nodeContains($cond, $call)) {
                            return null;
                        }
                    }
                    foreach ($parent->loop as $loopExpr) {
                        if ($this->nodeContains($loopExpr, $call)) {
                            return null;
                        }
                    }
                }

                return $parent;
            }

            $node = $parent;
        }
    }

    private function hoistAndGuard(
        string $source,
        Node\Expr\FuncCall $call,
        Stmt $target,
        DenyPolicy $deny,
    ): ?string {
        $callStart = $call->getStartFilePos();
        $callEnd = $call->getEndFilePos() + 1;
        $targetStart = $target->getStartFilePos();
        if ($targetStart < 0 || $callStart < $targetStart || $callEnd > \strlen($source)) {
            return null;
        }

        $id = $call->getAttribute('pregAuditId');
        $id = \is_int($id) ? $id : \abs(\crc32((string) $callStart));
        $var = '$__pregAudit' . $id;
        $callSource = substr($source, $callStart, $callEnd - $callStart);
        $sentinel = PcreCatalog::sentinel($this->functionName($call));
        $eol = $this->eol($source);
        $indent = $this->indentAt($source, $targetStart);

        $guardLines = $this->guardLines($var, $sentinel, $deny);
        $prefix = $var . ' = ' . $callSource . ';' . $eol;
        $prefix .= $this->indentBlock($guardLines, $indent, $eol);
        $prefix .= $eol . $indent;

        return $this->applyEdits($source, [
            [$targetStart, $targetStart, $prefix],
            [$callStart, $callEnd, $var],
        ]);
    }

    private function expressionGuard(string $source, Node\Expr\FuncCall $call, DenyPolicy $deny): string
    {
        $start = $call->getStartFilePos();
        $end = $call->getEndFilePos() + 1;
        $callSource = substr($source, $start, $end - $start);
        $sentinel = PcreCatalog::sentinel($this->functionName($call));
        $denyCode = $deny->compact();

        $replacement = '(static function ($__pregAuditR) {'
            . ' if (\\preg_last_error() !== \\PREG_NO_ERROR || $__pregAuditR === ' . $sentinel . ') { '
            . $denyCode
            . ' } return $__pregAuditR; })('
            . $callSource
            . ')';

        return $this->applyEdits($source, [[$start, $end, $replacement]]);
    }

    /**
     * @return list<string>
     */
    private function guardLines(string $valueExpression, string $sentinel, DenyPolicy $deny): array
    {
        $lines = [
            'if (\\preg_last_error() !== \\PREG_NO_ERROR || '
            . $valueExpression . ' === ' . $sentinel . ') {',
        ];
        foreach ($deny->lines() as $denyLine) {
            $lines[] = '    ' . $denyLine;
        }
        $lines[] = '}';

        return $lines;
    }

    /**
     * @param list<string> $lines
     */
    private function indentBlock(array $lines, string $indent, string $eol): string
    {
        return implode($eol, array_map(static fn(string $line): string => $indent . $line, $lines));
    }

    private function functionName(Node\Expr\FuncCall $call): string
    {
        if ($call->name instanceof Node\Name) {
            $last = strtolower($call->name->getLast());
            if (isset(PcreCatalog::FUNCTIONS[$last])) {
                return $last;
            }
        }

        // Findings always originate from a catalogued call. Fall back safely.
        return 'preg_match';
    }

    private function eol(string $source): string
    {
        return str_contains($source, "\r\n") ? "\r\n" : "\n";
    }

    private function indentAt(string $source, int $position): string
    {
        $lineStart = strrpos(substr($source, 0, $position), "\n");
        $lineStart = $lineStart === false ? 0 : $lineStart + 1;
        $indent = substr($source, $lineStart, $position - $lineStart);

        return preg_match('/^[ \t]*$/', $indent) === 1 ? $indent : '';
    }

    private function nodeContains(Node $container, Node $target): bool
    {
        if ($container === $target) {
            return true;
        }

        foreach ($container->getSubNodeNames() as $name) {
            $child = $container->$name;
            if ($child instanceof Node && $this->nodeContains($child, $target)) {
                return true;
            }
            if (\is_array($child)) {
                foreach ($child as $item) {
                    if ($item instanceof Node && $this->nodeContains($item, $target)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param list<array{0:int,1:int,2:string}> $edits
     */
    private function applyEdits(string $source, array $edits): string
    {
        usort($edits, static function (array $a, array $b): int {
            if ($a[0] === $b[0]) {
                return $b[1] <=> $a[1];
            }

            return $b[0] <=> $a[0];
        });

        foreach ($edits as [$start, $end, $text]) {
            $source = substr($source, 0, $start) . $text . substr($source, $end);
        }

        return $source;
    }
}
