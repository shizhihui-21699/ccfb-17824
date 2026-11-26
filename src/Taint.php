<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\Node;

/**
 * One data-flow dependency on a PCRE call.
 *
 * A non-precise taint means the error sentinel may still be indistinguishable
 * from a legitimate "no match / empty result" value. A precise error signal is
 * the boolean result of an exact sentinel or preg_last_error() test.
 */
final class Taint
{
    /**
     * @param list<string> $trace
     */
    public function __construct(
        public int $id,
        public string $function,
        public Node\Expr\FuncCall $call,
        public array $trace = [],
        public bool $preciseError = false,
    ) {
    }

    public function withStep(string $step, ?bool $preciseError = null): self
    {
        $copy = clone $this;
        $copy->trace[] = $step;
        if ($preciseError !== null) {
            $copy->preciseError = $preciseError;
        }

        return $copy;
    }
}
