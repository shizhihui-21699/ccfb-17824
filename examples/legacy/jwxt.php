<?php

/**
 * A small model of the legacy academic system's black-list input filter.
 *
 * It intentionally contains the data-flow shapes described in the audit task.
 * The patterns are linear enough that a long, valid Chinese course-selection
 * remark does not hit PCRE backtrack/JIT limits.
 */

function jwxt_deny(string $reason): never
{
    http_response_code(400);
    header('Content-Type: text/plain; charset=UTF-8');
    echo "rejected: {$reason}\n";
    exit(1);
}

function jwxt_check_remark(string $remark): string
{
    $blacklist = [
        '/union\s+select/iu',
        '/select\s+[\w\s,*]+\s+from/iu',
        '/insert\s+into/iu',
        '/drop\s+table/iu',
        '/delete\s+from/iu',
        '/update\s+\w+\s+set/iu',
    ];

    foreach ($blacklist as $pattern) {
        $hit = preg_match($pattern, $remark);
        $verdict = $hit ? 'block' : 'pass';
        if ($verdict === 'block') {
            jwxt_deny('invalid course selection remark');
        }
    }

    return 'accepted';
}

function jwxt_normalize_remark(string $remark): string
{
    // Old sanitizer-style call: null is the PCRE error return.
    $clean = preg_replace('/<[^>]*>/u', '', $remark);
    if (!$clean) {
        return '';
    }

    return trim($clean);
}

function jwxt_split_courses(string $courseList): array
{
    // Chinese and ASCII separators; false is the PCRE error return.
    $courses = preg_split('/[,，;；、]/u', $courseList);
    if (!$courses) {
        return [];
    }

    return $courses;
}

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath($argv[0] ?? '') === __FILE__) {
    $mode = $argv[1] ?? 'remark';
    $value = $argv[2] ?? '';
    if ($value === '-') {
        $value = (string) stream_get_contents(STDIN);
    }

    if ($mode === 'remark') {
        echo jwxt_check_remark($value), "\n";
    } elseif ($mode === 'normalize') {
        echo jwxt_normalize_remark($value), "\n";
    } elseif ($mode === 'split') {
        echo json_encode(jwxt_split_courses($value), JSON_UNESCAPED_UNICODE), "\n";
    }
}
