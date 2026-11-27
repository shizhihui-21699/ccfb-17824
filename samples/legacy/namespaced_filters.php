<?php
/**
 * Namespaced wrappers. This file is intentionally legal PHP: an open
 * namespace with no preceding global statements. The auditor must not
 * mistake the namespace-local preg_match for the global builtin.
 */

namespace legacy\compat;

/**
 * Namespace-local function that shadows the global builtin name.
 */
function preg_match($pattern, $subject)
{
    // Fully-qualified call to the real builtin, but the surrounding namespace
    // declares its own preg_match(), so the auditor leaves it for review
    // rather than rewriting the wrapper's internals.
    return \preg_match($pattern, $subject);
}

function wrapper($input)
{
    // Bare name resolves to legacy\compat\preg_match, NOT the global one:
    // must not be reported or rewritten.
    if (preg_match('/abc/', $input)) {
        return true;
    }
    return false;
}
