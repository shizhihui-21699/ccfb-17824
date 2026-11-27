#!/usr/bin/env php
<?php
/**
 * regex_audit - PCRE error-semantics auditor and fail-closed rewriter.
 *
 * Usage:
 *   regex_audit audit <path...> [--json=file] [--longtext-pattern=regex]
 *                              [--exclude=dir,dir] [--quiet]
 *   regex_audit fix   <path...> [--dry-run] [--runtime-path=rel/path.php]
 *                              [--require-style=require|comment]
 *                              [--policy=deny,longtext] [--no-lint]
 *                              [--json=file] [--longtext-pattern=regex]
 *
 * Exit codes: 0 = no vulnerable findings (audit) / all rewrites OK (fix),
 *             1 = vulnerable findings or rewrite errors,
 *             2 = usage/environment error.
 */

if (PHP_VERSION_ID < 70400) {
    fwrite(STDERR, "regex_audit requires PHP 7.4+ to run (the generated runtime supports PHP 5.6+).\n");
    exit(2);
}

spl_autoload_register(function ($class) {
    $prefix = 'RegexAudit\\';
    if (strpos($class, $prefix) !== 0) {
        return;
    }
    $file = __DIR__ . '/../src/' . substr($class, strlen($prefix)) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

use RegexAudit\Analyzer;
use RegexAudit\AnalyzerConfig;
use RegexAudit\FileCollector;
use RegexAudit\Reporter;
use RegexAudit\Rewriter;
use RegexAudit\TokenStream;

$opts = parseArgs($argv);
$command = isset($opts['_args'][0]) ? $opts['_args'][0] : '';
$paths = array_slice($opts['_args'], 1);

if ($command === '' || in_array($command, array('-h', '--help', 'help'), true) || empty($paths)) {
    fwrite(STDERR, usage());
    exit($command === '' ? 2 : 0);
}

if (!in_array($command, array('audit', 'fix'), true)) {
    fwrite(STDERR, "unknown command: $command\n\n" . usage());
    exit(2);
}

$config = AnalyzerConfig::fromCli($opts);
$collector = new FileCollector($config);
$files = $collector->collect($paths);

if (empty($files)) {
    fwrite(STDERR, "no PHP files found under: " . implode(', ', $paths) . "\n");
    exit(2);
}

$reporter = new Reporter();
$allFindings = array();
$hadError = false;

if ($command === 'audit') {
    foreach ($files as $file) {
        $source = @file_get_contents($file);
        if ($source === false) {
            fwrite(STDERR, "cannot read $file\n");
            $hadError = true;
            continue;
        }
        $ts = new TokenStream($source);
        $analyzer = new Analyzer($ts, $file, $config);
        $findings = $analyzer->analyze();
        foreach ($findings as $f) {
            $allFindings[] = $f;
        }
    }
    echo $reporter->renderText($allFindings);
    if (isset($opts['json'])) {
        writeJson((string) $opts['json'], $reporter->buildJson($allFindings));
    }
    $json = $reporter->buildJson($allFindings);
    exit($hadError || $json['summary']['vulnerable'] > 0 ? 1 : 0);
}

// fix -------------------------------------------------------------------
$dryRun = isset($opts['dry-run']);
$rewriter = new Rewriter($config);
$rewriteSummary = array(
    'files_changed' => 0,
    'calls_rewritten' => 0,
    'calls_skipped' => 0,
    'lint_failures' => 0,
    'backups' => array(),
    'errors' => array(),
);

foreach ($files as $file) {
    $source = @file_get_contents($file);
    if ($source === false) {
        fwrite(STDERR, "cannot read $file\n");
        $hadError = true;
        continue;
    }
    $ts = new TokenStream($source);
    $analyzer = new Analyzer($ts, $file, $config);
    $findings = $analyzer->analyze();

    $vuln = array_filter($findings, function ($f) {
        return $f->status === Analyzer::STATUS_VULNERABLE;
    });
    if (empty($vuln)) {
        continue;
    }

    if ($dryRun) {
        foreach ($vuln as $f) {
            echo sprintf(
                "dry-run: would rewrite %s:%d %s() -> RegexGuard::%s (policy %s)\n",
                $file,
                $f->line,
                $f->fnName,
                Analyzer::$targets[$f->fnName][0],
                $f->policy === 1 ? 'LONGTEXT' : 'DENY'
            );
            $allFindings[] = $f;
        }
        continue;
    }

    $result = $rewriter->rewriteFile($file, $source, $findings);
    if ($result->changed) {
        $rewriteSummary['files_changed']++;
        $rewriteSummary['calls_rewritten'] += $result->rewritten;
        if ($result->backupPath !== null) {
            $rewriteSummary['backups'][] = $result->backupPath;
        }
        echo sprintf(
            "fixed %s: %d call(s), require %s, lint=%s\n",
            $file,
            $result->rewritten,
            $result->requireInserted ? 'inserted' : 'present',
            $result->lintOk === null ? 'skipped' : ($result->lintOk ? 'ok' : 'FAIL')
        );
        // surface remaining findings after rewrite
        foreach ($result->reAuditFindings as $f) {
            $allFindings[] = $f;
        }
    } else {
        foreach ($result->errors as $e) {
            $rewriteSummary['errors'][] = "$file: $e";
            echo "error  $file: $e\n";
        }
    }
    $rewriteSummary['calls_skipped'] += $result->skipped;
    if ($result->lintOk === false) {
        $rewriteSummary['lint_failures']++;
        $hadError = true;
    }
}

if ($dryRun) {
    echo "\n(dry run; no files were modified)\n";
} else {
    echo "\n";
    echo "files changed: {$rewriteSummary['files_changed']}\n";
    echo "calls rewritten: {$rewriteSummary['calls_rewritten']}\n";
    echo "calls skipped: {$rewriteSummary['calls_skipped']}\n";
    if (!empty($rewriteSummary['backups'])) {
        echo "backups: " . count($rewriteSummary['backups']) . " (*.bak alongside originals)\n";
    }
    if (!empty($rewriteSummary['errors'])) {
        echo "errors:\n - " . implode("\n - ", $rewriteSummary['errors']) . "\n";
    }
    if (isset($opts['json'])) {
        $payload = $reporter->buildJson($allFindings);
        $payload['rewrite'] = $rewriteSummary;
        writeJson((string) $opts['json'], $payload);
    }
}
exit($hadError ? 1 : 0);

/* ---------------------------------------------------------------------- */

function usage()
{
    return <<<TXT
regex_audit - PCRE error-semantics auditor and fail-closed rewriter

Usage:
  regex_audit audit <file|dir>... [options]
  regex_audit fix   <file|dir>... [options]

Options:
  --json=FILE               write machine-readable report
  --dry-run                 (fix) show planned rewrites, change nothing
  --runtime-path=REL/PATH   require path inserted into rewritten files
                            (default: regex_guard.php)
  --require-style=STYLE     require (default) | comment
  --policy=LIST             only rewrite selected policies: deny,longtext
  --longtext-pattern=REGEX  extra subject/file regex selecting LONGTEXT policy
  --exclude=DIR,...         extra directory basenames to skip
  --no-lint                 do not run php -l after rewriting
  --quiet                   reduce output
  -h, --help                this help

What it detects:
  preg_match / preg_match_all / preg_replace / preg_replace_callback /
  preg_filter / preg_split call sites where the error return (false/null)
  is indistinguishable from a clean "no hit", including results propagated
  through variables, ternaries and boolean chains, and explicit
  === false / == null checks made without preg_last_error().

TXT;
}

function parseArgs(array $argv)
{
    $out = array('_args' => array());
    $n = count($argv);
    for ($i = 1; $i < $n; $i++) {
        $arg = $argv[$i];
        if ($arg[0] === '-' && $arg !== '-') {
            if (strpos($arg, '=') !== false) {
                list($k, $v) = explode('=', substr($arg, 2), 2);
                $out[$k] = $v;
            } else {
                $key = ltrim($arg, '-');
                // boolean flag, unless next token is a value
                $next = isset($argv[$i + 1]) ? $argv[$i + 1] : null;
                if ($next !== null && $next[0] !== '-') {
                    $out[$key] = $next;
                    $i++;
                } else {
                    $out[$key] = true;
                }
            }
        } else {
            $out['_args'][] = $arg;
        }
    }
    return $out;
}

function writeJson($path, array $payload)
{
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0775, true);
    }
    file_put_contents(
        $path,
        json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}
