<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\Node;

final class Finding
{
    /**
     * @param list<string> $trace
     * @param list<array<string, mixed>> $sinks
     */
    public function __construct(
        public string $id,
        public string $function,
        public Node\Expr\FuncCall $call,
        public int $line,
        public int $judgmentLine,
        public string $severity,
        public string $kind,
        public string $message,
        public array $trace,
        public array $sinks = [],
        public bool $fixable = true,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(string $relativePath): array
    {
        return [
            'id' => $this->id,
            'file' => $relativePath,
            'line' => $this->line,
            'judgment_line' => $this->judgmentLine,
            'severity' => $this->severity,
            'function' => $this->function,
            'sentinel' => PcreCatalog::sentinel($this->function),
            'kind' => $this->kind,
            'message' => $this->message,
            'trace' => $this->trace,
            'sinks' => array_map(static function (array $sink): array {
                return [
                    'kind' => $sink['kind'],
                    'line' => $sink['line'],
                    'description' => $sink['description'],
                    'trace' => $sink['trace'] ?? [],
                ];
            }, $this->sinks),
            'fixable' => $this->fixable,
        ];
    }
}
