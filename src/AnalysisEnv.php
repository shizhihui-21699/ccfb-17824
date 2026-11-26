<?php

declare(strict_types=1);

namespace PregAudit;

/**
 * Per-scope reaching definitions and guards.
 *
 * The analyzer owns the global call table and ID sequence; environments only
 * describe variables and dominating guards for one lexical/control-flow scope.
 */
final class AnalysisEnv
{
    public ?int $lastPcreId = null;

    /** @var array<string, array<int, Taint>> */
    public array $vars = [];

    /** @var array<int, true> IDs protected by a dominating error/deny guard. */
    public array $guarded = [];

    /**
     * @param array<string, array<int, Taint>> $vars
     * @param array<int, true> $guarded
     */
    public function __construct(array $vars = [], array $guarded = [])
    {
        $this->vars = $vars;
        $this->guarded = $guarded;
    }

    public function cloneForBranch(): self
    {
        // Taint objects are immutable except through withStep().
        return new self($this->vars, $this->guarded);
    }

    public function mergeBranch(self $branch): void
    {
        foreach ($branch->vars as $name => $taints) {
            if (!isset($this->vars[$name])) {
                $this->vars[$name] = $taints;
                continue;
            }

            $merged = $this->vars[$name];
            foreach ($taints as $id => $taint) {
                $merged[$id] = $taint;
            }
            $this->vars[$name] = $merged;
        }

        foreach ($branch->guarded as $id => $_) {
            $this->guarded[$id] = true;
        }
    }
}
