<?php

/**
 * Intentionally unsafe PCRE result-handling shapes used by the test suite.
 * Every function here models a real old-PHP blacklist/input-filter pattern.
 */

function pa_direct_truthy(string $input): string
{
    if (preg_match('/union\s+select/i', $input)) {
        return 'blocked';
    }

    return 'accepted';
}

function pa_direct_loose_zero(string $input): string
{
    if (preg_match('/select.*from/is', $input) == 0) {
        return 'accepted';
    }

    return 'blocked';
}

function pa_strict_one(string $input): string
{
    $hit = preg_match('/insert\s+into/i', $input);
    if ($hit === 1) {
        return 'blocked';
    }

    return 'accepted';
}

function pa_variable_ternary_chain(string $remark): string
{
    $hit = preg_match('/drop\s+table/i', $remark);
    $first = $hit;
    $verdict = $first ? 'block' : 'pass';
    if ($verdict === 'block') {
        return 'blocked';
    }

    return 'accepted';
}

function pa_ternary_return(string $remark): string
{
    $hit = preg_match('/delete\s+from/i', $remark);

    return $hit ? 'blocked' : 'accepted';
}

function pa_replace_truthiness(string $input): ?string
{
    $clean = preg_replace('/<script[^>]*>/iu', '', $input);
    if (!$clean) {
        return '';
    }

    return $clean;
}

function pa_replace_loose_null(string $input): string
{
    $clean = preg_replace('/onerror\s*=/iu', '', $input);
    if ($clean == null) {
        return '';
    }

    return $clean;
}

function pa_split_truthiness(string $input): array
{
    $parts = preg_split('/[,，;；]/u', $input);
    if (!$parts) {
        return [];
    }

    return $parts;
}

function pa_split_loose_false(string $input): int
{
    $parts = preg_split('/\s+/u', $input);
    if ($parts == false) {
        return 0;
    }

    return count($parts);
}

function pa_utf8_blacklist(string $remark): string
{
    $hit = preg_match('/退学|篡改成绩/u', $remark);
    $state = $hit === 1 ? 'block' : 'accept';

    return $state === 'block' ? 'blocked' : 'accepted';
}
