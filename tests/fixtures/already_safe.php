<?php

/**
 * Correct patterns. The auditor should not report these as vulnerable.
 */

function pa_safe_assignment_guard(string $input): string
{
    $hit = preg_match('/union\s+select/i', $input);
    if ($hit === false || preg_last_error() !== PREG_NO_ERROR) {
        throw new RuntimeException('regex error');
    }

    return $hit === 1 ? 'blocked' : 'accepted';
}

function pa_safe_last_error_first(string $input): string
{
    $hit = preg_match('/select.*from/is', $input);
    if (preg_last_error() !== PREG_NO_ERROR) {
        http_response_code(400);
        exit(1);
    }

    return $hit ? 'blocked' : 'accepted';
}

function pa_safe_compound_condition(string $input): string
{
    $hit = preg_match('/drop\s+table/i', $input);
    if ($hit === false || preg_last_error() !== PREG_NO_ERROR) {
        throw new RuntimeException('regex error');
    }

    if ($hit === 1 && preg_last_error() === PREG_NO_ERROR) {
        return 'blocked';
    }

    return 'accepted';
}

function pa_safe_split_strict_and_error(string $input): array
{
    $parts = preg_split('/,/u', $input);
    if ($parts === false || preg_last_error() !== PREG_NO_ERROR) {
        throw new RuntimeException('split error');
    }

    return $parts;
}
