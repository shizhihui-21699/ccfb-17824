<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\Node;

/**
 * Metadata for PHP PCRE functions whose return value carries an error sentinel.
 */
final class PcreCatalog
{
    /**
     * @var array<string, array{sentinel: 'false'|'null', returns: string}>
     */
    public const FUNCTIONS = [
        'preg_match' => ['sentinel' => 'false', 'returns' => '0|1|false'],
        'preg_match_all' => ['sentinel' => 'false', 'returns' => 'int|false'],
        'preg_split' => ['sentinel' => 'false', 'returns' => 'array|false'],
        'preg_grep' => ['sentinel' => 'false', 'returns' => 'array|false'],
        'preg_replace' => ['sentinel' => 'null', 'returns' => 'string|array|null'],
        'preg_replace_callback' => ['sentinel' => 'null', 'returns' => 'string|array|null'],
        'preg_replace_callback_array' => ['sentinel' => 'null', 'returns' => 'string|array|null'],
        'preg_filter' => ['sentinel' => 'null', 'returns' => 'mixed|null'],
    ];

    /**
     * Resolve a function call name to a built-in PCRE function.
     *
     * @param array<string, string> $useAliases lower-case alias => canonical lower-case name
     */
    public static function resolveCall(Node\Name $name, array $useAliases = []): ?string
    {
        $parts = $name->getParts();
        $last = strtolower((string) end($parts));

        if ($name instanceof Node\Name\FullyQualified) {
            return isset(self::FUNCTIONS[$last]) ? $last : null;
        }

        // A one-part unqualified name can fall back from the namespace to global PHP.
        if (\count($parts) === 1) {
            $called = strtolower($parts[0]);
            if (isset($useAliases[$called])) {
                return $useAliases[$called];
            }

            return isset(self::FUNCTIONS[$called]) ? $called : null;
        }

        return null;
    }

    public static function sentinel(string $function): string
    {
        return self::FUNCTIONS[$function]['sentinel'] ?? 'false';
    }
}
