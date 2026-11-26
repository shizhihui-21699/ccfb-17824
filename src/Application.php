<?php

declare(strict_types=1);

namespace PregAudit;

final class Application
{
    private PhpParserService $parser;
    private Analyzer $analyzer;
    private Fixer $fixer;
    private FileFinder $files;

    public function __construct()
    {
        $this->parser = new PhpParserService();
        $this->analyzer = new Analyzer();
        $this->fixer = new Fixer();
        $this->files = new FileFinder();
    }

    /**
     * @param list<string> $argv
     */
    public function run(array $argv): int
    {
        array_shift($argv); // script name
        $command = 'audit';
        if (isset($argv[0]) && !str_starts_with($argv[0], '-') && \in_array($argv[0], ['audit', 'fix', 'probe', 'help'], true)) {
            $command = array_shift($argv);
        }

        if ($command === 'help' || $this->hasFlag($argv, ['-h', '--help'])) {
            $this->printHelp();

            return 0;
        }

        if ($command === 'probe') {
            return $this->runProbe($argv);
        }

        $options = $this->parseOptions($argv);
        if ($options['paths'] === []) {
            $options['paths'] = [getcwd() ?: '.'];
        }

        $paths = array_map(static fn(string $p): string => $p, $options['paths']);
        $phpFiles = $this->files->find($paths, $options['extensions'], $options['include-vendor']);
        if ($phpFiles === []) {
            fwrite(STDERR, "preg-audit: no PHP files found in " . implode(', ', $paths) . "\n");

            return 2;
        }

        $deny = new DenyPolicy($options['deny'], $options['deny-code']);
        $reports = [];
        $allFindings = [];
        $fixedFiles = [];
        $parseErrors = [];

        foreach ($phpFiles as $file) {
            $source = file_get_contents($file);
            if ($source === false) {
                $parseErrors[] = ['file' => $file, 'errors' => ['unreadable file']];
                continue;
            }

            $original = $source;
            $fixActions = [];
            $result = $this->parser->parse($source);

            if ($result['ast'] === null) {
                $parseErrors[] = ['file' => $file, 'errors' => $result['errors']];
                continue;
            }

            $analysis = $this->analyzer->analyze($result['ast'], $options['deny-functions']);
            $findings = $analysis['findings'];

            if ($command === 'fix' || $options['fix']) {
                $maxPasses = max(1, \count($analysis['calls']) + 3);
                for ($pass = 0; $pass < $maxPasses; $pass++) {
                    $parsed = $this->parser->parse($source);
                    if ($parsed['ast'] === null) {
                        $parseErrors[] = ['file' => $file, 'errors' => $parsed['errors']];
                        break;
                    }
                    $current = $this->analyzer->analyze($parsed['ast'], $options['deny-functions']);
                    if ($current['findings'] === []) {
                        break;
                    }

                    $fix = $this->fixer->fixFirst($source, $current['findings'], $deny);
                    if ($fix === null) {
                        break;
                    }

                    $source = $fix['source'];
                    $fixActions[] = [
                        'strategy' => $fix['strategy'],
                        'id' => $fix['finding']->id,
                        'line' => $fix['finding']->line,
                        'function' => $fix['finding']->function,
                    ];
                }

                if ($source !== $original) {
                    if (!$options['dry-run']) {
                        file_put_contents($file, $source);
                    }
                    $fixedFiles[] = [
                        'file' => $file,
                        'actions' => $fixActions,
                        'dry_run' => $options['dry-run'],
                    ];
                }

                // Re-analyze final source for report.
                $final = $this->parser->parse($source);
                if ($final['ast'] !== null) {
                    $analysis = $this->analyzer->analyze($final['ast'], $options['deny-functions']);
                    $findings = $analysis['findings'];
                }
            }

            $relative = $this->relativePath($file, $options['base']);
            $fileFindings = array_map(static fn(Finding $f): array => $f->toArray($relative), $findings);
            foreach ($findings as $finding) {
                $allFindings[] = $finding->toArray($relative);
            }

            $reports[] = [
                'file' => $relative,
                'absolute_path' => $file,
                'pcre_calls' => \count($analysis['calls']),
                'findings' => $fileFindings,
                'fixes' => $fixActions,
            ];
        }

        if ($options['format'] === 'json') {
            $payload = [
                'tool' => 'preg-error-audit',
                'summary' => [
                    'files' => \count($phpFiles),
                    'findings' => \count($allFindings),
                    'high' => $this->countSeverity($allFindings, 'high'),
                    'medium' => $this->countSeverity($allFindings, 'medium'),
                    'low' => $this->countSeverity($allFindings, 'low'),
                    'fixed_files' => \count($fixedFiles),
                    'parse_errors' => \count($parseErrors),
                ],
                'findings' => $allFindings,
                'files' => $reports,
                'fixed_files' => $fixedFiles,
                'parse_errors' => $parseErrors,
            ];
            $this->writeOutput($options['output'], json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        } elseif ($options['format'] === 'sarif') {
            $this->writeOutput($options['output'], $this->toSarif($allFindings, $reports));
        } else {
            $text = $this->toText($reports, $fixedFiles, $parseErrors, $options);
            $this->writeOutput($options['output'], $text);
        }

        if ($parseErrors !== [] && $options['fail-on'] !== 'none') {
            return 2;
        }

        if ($command === 'fix' || $options['fix']) {
            // A failed rewrite leaves findings; expose that in CI.
            $remainingHigh = $this->countSeverity($allFindings, 'high');

            return $remainingHigh > 0 ? 1 : 0;
        }

        return $this->shouldFail($allFindings, $options['fail-on']) ? 1 : 0;
    }

    /**
     * @param list<string> $argv
     * @return array{
     *   paths: list<string>,
     *   format: string,
     *   fix: bool,
     *   dry-run: bool,
     *   deny: string,
     *   deny-code: ?string,
     *   deny-functions: list<string>,
     *   extensions: list<string>,
     *   include-vendor: bool,
     *   fail-on: string,
     *   base: ?string,
     *   output: ?string
     * }
     */
    private function parseOptions(array $argv): array
    {
        $options = [
            'paths' => [],
            'format' => 'text',
            'fix' => false,
            'dry-run' => false,
            'deny' => DenyPolicy::EXIT,
            'deny-code' => null,
            'deny-functions' => [],
            'extensions' => ['php', 'inc', 'phtml'],
            'include-vendor' => false,
            'fail-on' => 'high',
            'base' => null,
            'output' => null,
        ];

        foreach ($argv as $arg) {
            if (!str_starts_with($arg, '--')) {
                $options['paths'][] = $arg;
                continue;
            }

            if ($arg === '--json') {
                $options['format'] = 'json';
            } elseif (str_starts_with($arg, '--format=')) {
                $format = substr($arg, 9);
                $options['format'] = \in_array($format, ['json', 'sarif', 'text'], true) ? $format : 'text';
            } elseif ($arg === '--sarif') {
                $options['format'] = 'sarif';
            } elseif ($arg === '--fix') {
                $options['fix'] = true;
            } elseif ($arg === '--dry-run') {
                $options['dry-run'] = true;
            } elseif ($arg === '--include-vendor') {
                $options['include-vendor'] = true;
            } elseif (str_starts_with($arg, '--deny=')) {
                $value = substr($arg, 7);
                $options['deny'] = $value === 'throw' ? DenyPolicy::THROW : DenyPolicy::EXIT;
            } elseif (str_starts_with($arg, '--deny-code=')) {
                $options['deny-code'] = substr($arg, 12);
            } elseif (str_starts_with($arg, '--deny-functions=')) {
                $options['deny-functions'] = array_values(array_filter(explode(',', substr($arg, 17))));
            } elseif (str_starts_with($arg, '--extensions=')) {
                $options['extensions'] = array_values(array_filter(explode(',', substr($arg, 13))));
            } elseif (str_starts_with($arg, '--fail-on=')) {
                $options['fail-on'] = substr($arg, 10);
            } elseif (str_starts_with($arg, '--base=')) {
                $options['base'] = substr($arg, 7);
            } elseif (str_starts_with($arg, '--output=')) {
                $options['output'] = substr($arg, 9);
            }
        }

        if ($options['deny-functions'] === []) {
            $options['deny-functions'] = [];
        } else {
            $options['deny-functions'] = array_map(
                static fn(string $name): string => @preg_match('/^([\/#~]).*\1[a-zA-Z]*$/', $name) === 1
                    ? $name
                    : '/^' . preg_quote($name, '/') . '$/i',
                $options['deny-functions'],
            );
        }

        return $options;
    }

    /**
     * @param list<string> $argv
     * @param list<string> $flags
     */
    private function hasFlag(array $argv, array $flags): bool
    {
        foreach ($argv as $arg) {
            if (\in_array($arg, $flags, true)) {
                return true;
            }
        }

        return false;
    }

    private function printHelp(): void
    {
        echo <<<'TXT'
preg-error-audit — audit/fix PHP PCRE false/null error semantics

Usage:
  bin/preg-audit audit [paths...] [options]
  bin/preg-audit fix   [paths...] [options]
  bin/preg-audit probe [--jit=both|off|on] <pattern> <input-file|->

Commands:
  audit   Report call sites that can confuse a PCRE error with no match.
  fix     Rewrite those sites with an explicit preg_last_error() deny guard.
  probe   Run a pattern against input under JIT off/on and show the PCRE code.

Options:
  --json                     JSON report
  --sarif                    SARIF 2.1.0 report
  --output=FILE              Write report to FILE instead of stdout
  --dry-run                  Show fix actions without writing files
  --deny=exit|throw          Generated failure policy (default: exit)
  --deny-code='statement;'   Custom deny statement; a throw is appended
  --deny-functions=a,b       Extra function names treated as terminating denies;
                             regex patterns may be supplied as /.../
  --extensions=php,inc,phtml File extensions
  --include-vendor           Do not skip vendor/node_modules/.git
  --fail-on=high|medium|low|none
                             Exit non-zero when findings at this level exist
  --base=DIR                 Relative report paths from DIR

The audit is semantic, not length-threshold based: JIT/backtrack/UTF-8 failures
are all caught by checking preg_last_error() !== PREG_NO_ERROR.

TXT;
    }

    /**
     * @param list<array<string, mixed>> $reports
     * @param list<array<string, mixed>> $fixedFiles
     * @param list<array<string, mixed>> $parseErrors
     * @param array<string, mixed> $options
     */
    private function toText(array $reports, array $fixedFiles, array $parseErrors, array $options): string
    {
        $out = [];
        $total = 0;
        foreach ($reports as $report) {
            if ($report['findings'] === [] && $report['fixes'] === []) {
                continue;
            }

            $out[] = '';
            $out[] = $report['file'];
            foreach ($report['findings'] as $finding) {
                $total++;
                $out[] = sprintf(
                    '  %s %s:%d  %s',
                    strtoupper((string) $finding['severity']),
                    $report['file'],
                    $finding['line'],
                    $finding['message'],
                );
                $out[] = '    judgment at line ' . $finding['judgment_line'] . ' (' . $finding['kind'] . ')';
                $out[] = '    trace: ' . implode(' -> ', $finding['trace']);
            }

            foreach ($report['fixes'] as $fix) {
                $out[] = sprintf('  FIXED %s (%s) at original line %d', $fix['id'], $fix['strategy'], $fix['line']);
            }
        }

        if ($total === 0 && $fixedFiles === []) {
            $out[] = 'No PCRE error-semantics findings.';
        } else {
            array_unshift($out, "preg-error-audit: {$total} finding(s)");
        }

        foreach ($parseErrors as $error) {
            $out[] = '';
            $out[] = 'PARSE ERROR ' . $error['file'];
            foreach ($error['errors'] as $message) {
                $out[] = '  ' . $message;
            }
        }

        if ($options['dry-run'] && $fixedFiles !== []) {
            $out[] = '';
            $out[] = 'Dry run: no files were written.';
        }

        return implode("\n", $out) . "\n";
    }

    /**
     * @param list<array<string, mixed>> $findings
     */
    private function toSarif(array $findings, array $reports): string
    {
        $rules = [
            [
                'id' => 'pcre-failure-confused-with-no-match',
                'shortDescription' => ['text' => 'PCRE failure return is confused with no match'],
                'defaultConfiguration' => ['level' => 'error'],
            ],
        ];
        $results = array_map(static function (array $finding): array {
            return [
                'ruleId' => 'pcre-failure-confused-with-no-match',
                'level' => $finding['severity'] === 'high' ? 'error' : ($finding['severity'] === 'medium' ? 'warning' : 'note'),
                'message' => ['text' => $finding['message']],
                'locations' => [[
                    'physicalLocation' => [
                        'artifactLocation' => ['uri' => $finding['file']],
                        'region' => ['startLine' => $finding['line']],
                    ],
                ]],
            ];
        }, $findings);

        return json_encode([
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => ['driver' => ['name' => 'preg-error-audit', 'rules' => $rules]],
                'results' => $results,
            ]],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    }

    private function writeOutput(?string $file, string $content): void
    {
        if ($file === null) {
            echo $content;

            return;
        }

        file_put_contents($file, $content);
    }

    private function relativePath(string $file, ?string $base): string
    {
        $base = $base !== null ? rtrim($base, '/') : (getcwd() ?: '.');
        $realBase = realpath($base) ?: $base;
        $realFile = realpath($file) ?: $file;
        if (str_starts_with($realFile, $realBase . '/')) {
            return substr($realFile, \strlen($realBase) + 1);
        }

        return $file;
    }

    /**
     * @param list<array<string, mixed>> $findings
     */
    private function countSeverity(array $findings, string $severity): int
    {
        return \count(array_filter($findings, static fn(array $f): bool => ($f['severity'] ?? '') === $severity));
    }

    /**
     * @param list<array<string, mixed>> $findings
     */
    private function shouldFail(array $findings, string $failOn): bool
    {
        if ($failOn === 'none') {
            return false;
        }

        $rank = ['low' => 1, 'medium' => 2, 'high' => 3];
        $threshold = $rank[$failOn] ?? 3;
        foreach ($findings as $finding) {
            if (($rank[$finding['severity']] ?? 1) >= $threshold) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<string> $argv
     */
    private function runProbe(array $argv): int
    {
        // Minimal implementation is in bin/preg-audit-probe to keep this class
        // focused. Delegate by executing the bundled PHP probe script.
        $probe = \dirname(__DIR__) . '/bin/preg-audit-probe';
        $command = PHP_BINARY . ' ' . escapeshellarg($probe);
        foreach ($argv as $arg) {
            $command .= ' ' . escapeshellarg($arg);
        }
        passthru($command, $code);

        return $code ?? 1;
    }
}
