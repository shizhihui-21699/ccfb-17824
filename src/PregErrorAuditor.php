<?php

declare(strict_types=1);

namespace PregAudit;

/**
 * Small programmatic facade for auditing and fixing PHP source strings/files.
 *
 * The CLI is a thin wrapper around this class.
 */
final class PregErrorAuditor
{
    public function __construct(
        private PhpParserService $parser = new PhpParserService(),
        private Analyzer $analyzer = new Analyzer(),
        private Fixer $fixer = new Fixer(),
    ) {
    }

    /**
     * @param list<string> $denyFunctionPatterns
     * @return array{errors:list<string>, findings:list<Finding>, calls:array<int,array<string,mixed>>}
     */
    public function auditSource(string $source, array $denyFunctionPatterns = []): array
    {
        $parsed = $this->parser->parse($source);
        if ($parsed['ast'] === null) {
            return ['errors' => $parsed['errors'], 'findings' => [], 'calls' => []];
        }

        $result = $this->analyzer->analyze($parsed['ast'], $denyFunctionPatterns);

        return ['errors' => [], 'findings' => $result['findings'], 'calls' => $result['calls']];
    }

    /**
     * Iteratively fix every currently detected finding.
     *
     * @param array{deny?:DenyPolicy, deny_mode?:string, deny_code?:?string, deny_functions?:list<string>, max_passes?:int} $options
     * @return array{source:string, changed:bool, actions:list<array<string,mixed>>, remaining:list<Finding>, parse_errors:list<string>}
     */
    public function fixSource(string $source, array $options = []): array
    {
        $deny = $options['deny']
            ?? new DenyPolicy($options['deny_mode'] ?? DenyPolicy::EXIT, $options['deny_code'] ?? null);
        $denyFunctions = $options['deny_functions'] ?? [];
        $actions = [];
        $original = $source;
        $parseErrors = [];
        $maxPasses = $options['max_passes'] ?? 1000;

        for ($pass = 0; $pass < $maxPasses; $pass++) {
            $parsed = $this->parser->parse($source);
            if ($parsed['ast'] === null) {
                $parseErrors = $parsed['errors'];
                break;
            }

            $analysis = $this->analyzer->analyze($parsed['ast'], $denyFunctions);
            if ($analysis['findings'] === []) {
                break;
            }

            $fix = $this->fixer->fixFirst($source, $analysis['findings'], $deny);
            if ($fix === null) {
                break;
            }

            $source = $fix['source'];
            $actions[] = [
                'pass' => $pass + 1,
                'strategy' => $fix['strategy'],
                'id' => $fix['finding']->id,
                'line' => $fix['finding']->line,
                'function' => $fix['finding']->function,
            ];
        }

        $final = $this->auditSource($source, $denyFunctions);

        return [
            'source' => $source,
            'changed' => $source !== $original,
            'actions' => $actions,
            'remaining' => $final['findings'],
            'parse_errors' => array_merge($parseErrors, $final['errors']),
        ];
    }

    /**
     * @return array{errors:list<string>, findings:list<Finding>, calls:array<int,array<string,mixed>>}
     */
    public function auditFile(string $path, array $denyFunctionPatterns = []): array
    {
        $source = file_get_contents($path);
        if ($source === false) {
            return ['errors' => ["cannot read {$path}"], 'findings' => [], 'calls' => []];
        }

        return $this->auditSource($source, $denyFunctionPatterns);
    }

    /**
     * @param array<string,mixed> $options
     * @return array{changed:bool, actions:list<array<string,mixed>>, remaining:list<Finding>, parse_errors:list<string>}
     */
    public function fixFile(string $path, array $options = []): array
    {
        $source = file_get_contents($path);
        if ($source === false) {
            return [
                'changed' => false,
                'actions' => [],
                'remaining' => [],
                'parse_errors' => ["cannot read {$path}"],
            ];
        }

        $result = $this->fixSource($source, $options);
        if ($result['changed'] && empty($options['dry_run'])) {
            file_put_contents($path, $result['source']);
        }

        return [
            'changed' => $result['changed'],
            'actions' => $result['actions'],
            'remaining' => $result['remaining'],
            'parse_errors' => $result['parse_errors'],
        ];
    }
}
