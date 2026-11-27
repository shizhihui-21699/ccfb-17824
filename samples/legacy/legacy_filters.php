<?php
/**
 * Sample legacy course-selection input filters.
 * Deliberately written in the vulnerable blacklist style the auditor targets.
 */

// ---- 1. direct blacklist if: catastrophic backtracking => false => bypass
function filter_student_id($input)
{
    $pattern = '/(select|insert|update|delete|drop)+/i';
    if (preg_match($pattern, $input)) {
        http_403('illegal character in student id');
        return false;
    }
    return $input;
}

// ---- 2. result stored in a variable, decision made later (taint tracking)
function filter_course_code($input)
{
    $hit = preg_match('/[\'"()=;]/', $input);
    if (!$hit) {
        return $input; // false on PCRE failure lands here
    }
    http_403('illegal course code');
    return false;
}

// ---- 3. ternary consumption
function filter_class_name($input)
{
    $clean = preg_match('/<script>/i', $input) ? sanitize($input) : $input;
    return $clean;
}

// ---- 4. explicit === false without preg_last_error() - still fail-open
function filter_dormitory($input)
{
    $r = preg_match('/(union\s+select|or\s+1=1)+/i', $input);
    if ($r === false) {
        return false; // only catches literal false; on bypass this branch is
                      // indistinguishable from 0, and no error code is read
    }
    if ($r === 1) {
        http_403('sql keyword detected');
        return false;
    }
    return $input;
}

// ---- 5. preg_replace whose null return is treated as "nothing replaced"
function strip_sql_keywords($input)
{
    $out = preg_replace('/(union\s+select|sleep\(|benchmark\()+/i', '', $input);
    if ($out === null) {
        return ''; // bug: null can also mean engine failure, but this code
    }              // never reads preg_last_error()
    return $out;
}

// ---- 6. preg_split false return ignored
function tokenize_search($query)
{
    $tokens = preg_split('/[\s,]+/', $query);
    if ($tokens === false) {
        $tokens = array($query);
    }
    return $tokens;
}

// ---- 7. /u modifier on free text that may contain invalid UTF-8
function filter_feedback($input)
{
    if (preg_match('/违禁词|敏感词/u', $input)) {
        http_403('feedback contains forbidden words');
        return false;
    }
    return $input;
}

// ---- 8. long legitimate course remark - must NOT be denied by length
function save_course_remark($remark)
{
    if (preg_match('/(drop\s+table|information_schema)+/i', $remark)) {
        http_403('remark rejected');
        return false;
    }
    return db_insert('course_remarks', array('content' => $remark));
}

// ---- 9. boolean chain through variable and coalesce
function filter_nickname($input)
{
    $a = preg_match('/\.\.\/|\.\.\\\\/', $input);
    $b = preg_match('/\\x00/', $input);
    if ($a || $b) {
        http_403('path traversal / null byte');
        return false;
    }
    return $input;
}

// ---- 10. already safe: explicit last-error check, must not be rewritten
function filter_safe_guard($input)
{
    $r = preg_match('/(select|insert)+/i', $input);
    if ($r === false) {
        $err = preg_last_error();
        if ($err !== PREG_NO_ERROR) {
            throw new RuntimeException('regex engine failure: ' . $err);
        }
    }
    return $input;
}

// ---- 11. method/namespaced calls must not be mistaken for builtins
class LegacyFilter
{
    public function preg_match($p, $s)
    {
        return 1; // user-defined method, unrelated to PCRE
    }

    public function check($input)
    {
        if ($this->preg_match('/x/', $input)) {
            return true;
        }
        return false;
    }
}

// ---- 12. preg_replace_callback and preg_filter error returns
function clean_title($input)
{
    return preg_replace_callback('/<(\w+)[^>]*>/', function ($m) {
        return htmlspecialchars($m[0]);
    }, $input);
}

function filter_tags($input)
{
    return preg_filter('/<[^>]+>/', '', $input);
}

// ---- 13. preg_match_all assigned then compared later
function count_bad_chars($input)
{
    $cnt = preg_match_all('/[\x00-\x1f]/', $input, $mm);
    return $cnt == 0 ? $input : null;
}

// ---- 14. namespaced same-name functions live in namespaced_filters.php
//          and must be excluded there rather than rewritten here.

