<?php
/**
 * RegexGuard - PCRE fail-closed runtime helper
 *
 * Drop-in wrapper for the preg_* family that treats every PCRE runtime
 * error (backtrack/recursion/JIT limits, bad UTF-8, internal error) as an
 * explicit, handled condition instead of letting the function's falsy
 * return value be confused with "no match".
 *
 * Compatibility: PHP 5.6+ (no scalar types, no ?? operator, array() syntax).
 * The auditing/rewrite tool itself requires PHP 7.4+, this runtime does not.
 *
 * Policies (last argument of every wrapper):
 *   RegexGuard::POLICY_DENY     (default) fail closed: throw RegexGuardException
 *   RegexGuard::POLICY_LONGTEXT long free-text fields (remarks, memos...):
 *                               try exact-semantics rescues first, then a
 *                               linear-time fallback; legitimate long text is
 *                               never rejected just because the regex gave up
 */

class RegexGuardException extends Exception
{
    /** @var integer one of the PREG_* error constants */
    private $pcreCode;
    /** @var string */
    private $pcreCodeName;
    /** @var string */
    private $patternPreview;
    /** @var integer */
    private $subjectLength;

    public function __construct($pcreCode, $pcreCodeName, $message, $patternPreview, $subjectLength)
    {
        parent::__construct($message);
        $this->pcreCode = (int) $pcreCode;
        $this->pcreCodeName = $pcreCodeName;
        $this->patternPreview = $patternPreview;
        $this->subjectLength = (int) $subjectLength;
    }

    public function getPcreCode()
    {
        return $this->pcreCode;
    }

    public function getPcreCodeName()
    {
        return $this->pcreCodeName;
    }

    public function getPatternPreview()
    {
        return $this->patternPreview;
    }

    public function getSubjectLength()
    {
        return $this->subjectLength;
    }
}

class RegexGuard
{
    const POLICY_DENY = 0;
    const POLICY_LONGTEXT = 1;

    /** @var array literal needles denied by the linear long-text fallback */
    private static $longTextNeedles = array();

    /** @var string control characters rejected by the linear fallback */
    private static $controlCharBlacklist = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f";

    /** @var integer raised backtrack limit used by the NO_JIT rescue pass */
    private static $rescueBacktrackLimit = 10000000;

    /**
     * Configure the literal (non-regex) needles the long-text fallback denies.
     * Every needle is matched case-insensitively with stristr (linear time,
     * zero backtracking). Example: array("union select", "' or '1'='1").
     *
     * @param array $needles
     * @return void
     */
    public static function setLongTextNeedles(array $needles)
    {
        self::$longTextNeedles = array_values($needles);
    }

    /**
     * @param integer $limit
     * @return void
     */
    public static function setRescueBacktrackLimit($limit)
    {
        self::$rescueBacktrackLimit = (int) $limit;
    }

    /**
     * Human-readable name of the current PCRE error.
     *
     * @return string
     */
    public static function lastErrorName()
    {
        return self::errorName(preg_last_error());
    }

    /**
     * @param integer $code
     * @return string
     */
    public static function errorName($code)
    {
        $map = array(
            PREG_NO_ERROR => 'PREG_NO_ERROR',
            PREG_INTERNAL_ERROR => 'PREG_INTERNAL_ERROR',
            PREG_BACKTRACK_LIMIT_ERROR => 'PREG_BACKTRACK_LIMIT_ERROR',
            PREG_RECURSION_LIMIT_ERROR => 'PREG_RECURSION_LIMIT_ERROR',
            PREG_BAD_UTF8_ERROR => 'PREG_BAD_UTF8_ERROR',
            PREG_BAD_UTF8_OFFSET_ERROR => 'PREG_BAD_UTF8_OFFSET_ERROR',
            PREG_JIT_STACKLIMIT_ERROR => 'PREG_JIT_STACKLIMIT_ERROR',
        );
        return isset($map[$code]) ? $map[$code] : 'UNKNOWN_PCRE_ERROR(' . $code . ')';
    }

    /* ------------------------------------------------------------------ *
     * Public wrappers - signatures mirror the native preg_* functions,  *
     * with one extra trailing $policy argument.                          *
     * ------------------------------------------------------------------ */

    /**
     * @param string|array $pattern
     * @param string       $subject
     * @param array|null   $matches
     * @param integer      $flags
     * @param integer      $offset
     * @param integer      $policy
     * @return integer 1 = matched, 0 = no match (never false on return)
     */
    public static function match($pattern, $subject, &$matches = null, $flags = 0, $offset = 0, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use (&$matches, $flags, $offset) {
            return @preg_match($p, $s, $matches, $flags, $offset);
        };
        return self::guard($pattern, $subject, $policy, $invoke, null, 'preg_match');
    }

    /**
     * @param string|array $pattern
     * @param string       $subject
     * @param array|null   $matches
     * @param integer      $flags
     * @param integer      $offset
     * @param integer      $policy
     * @return integer
     */
    public static function matchAll($pattern, $subject, &$matches = null, $flags = 0, $offset = 0, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use (&$matches, $flags, $offset) {
            return @preg_match_all($p, $s, $matches, $flags, $offset);
        };
        return self::guard($pattern, $subject, $policy, $invoke, null, 'preg_match_all');
    }

    /**
     * @param string|array       $pattern
     * @param string|array       $replacement
     * @param string|array       $subject
     * @param integer            $limit
     * @param integer|null       $count
     * @param integer            $policy
     * @return string|array native preg_replace result; null never escapes
     */
    public static function replace($pattern, $replacement, $subject, $limit = -1, &$count = null, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use ($replacement, $limit, &$count) {
            return @preg_replace($p, $replacement, $s, $limit, $count);
        };
        $benign = function ($s) {
            return $s; // blacklist replacement could not run: keep untouched,
        };             // linear fallback has already proven the content benign
        return self::guard($pattern, $subject, $policy, $invoke, $benign, 'preg_replace');
    }

    /**
     * @param string|array       $pattern
     * @param callable           $callback
     * @param string|array       $subject
     * @param integer            $limit
     * @param integer|null       $count
     * @param integer            $policy
     * @return string|array
     */
    public static function replaceCallback($pattern, $callback, $subject, $limit = -1, &$count = null, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use ($callback, $limit, &$count) {
            return @preg_replace_callback($p, $callback, $s, $limit, $count);
        };
        $benign = function ($s) {
            return $s;
        };
        return self::guard($pattern, $subject, $policy, $invoke, $benign, 'preg_replace_callback');
    }

    /**
     * @param string|array       $pattern
     * @param string|array       $replacement
     * @param string|array       $subject
     * @param integer            $limit
     * @param integer|null       $count
     * @param integer            $policy
     * @return string|array
     */
    public static function filter($pattern, $replacement, $subject, $limit = -1, &$count = null, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use ($replacement, $limit, &$count) {
            return @preg_filter($p, $replacement, $s, $limit, $count);
        };
        $benign = function ($s) {
            return $s;
        };
        return self::guard($pattern, $subject, $policy, $invoke, $benign, 'preg_filter');
    }

    /**
     * @param string|array $pattern
     * @param string       $subject
     * @param integer      $limit
     * @param integer      $flags
     * @param integer      $policy
     * @return array native preg_split result; false never escapes
     */
    public static function split($pattern, $subject, $limit = -1, $flags = 0, $policy = self::POLICY_DENY)
    {
        $invoke = function ($p, $s) use ($limit, $flags) {
            return @preg_split($p, $s, $limit, $flags);
        };
        $benign = function ($s) {
            return array($s); // whole subject as a single chunk: fail safe
        };
        return self::guard($pattern, $subject, $policy, $invoke, $benign, 'preg_split');
    }

    /* ------------------------------------------------------------------ *
     * Core guard                                                          *
     * ------------------------------------------------------------------ */

    /**
     * Run a preg_* invocation and convert PCRE error semantics into an
     * explicit fail-closed decision.
     *
     * @param mixed    $pattern  original pattern (string|array), for rescues
     * @param mixed    $subject  original subject (string|array)
     * @param integer  $policy   one of the POLICY_* constants
     * @param callable $invoke   function($patternOverride, $subjectOverride)
     * @param callable|null $benign function returning the safe "allow" value
     * @param string   $fnName   native function name, for diagnostics
     * @return mixed
     * @throws RegexGuardException on any unhandled PCRE error
     */
    private static function guard($pattern, $subject, $policy, $invoke, $benign, $fnName)
    {
        $result = $invoke($pattern, $subject);
        if (preg_last_error() === PREG_NO_ERROR) {
            return $result;
        }

        $firstError = preg_last_error();

        if ($policy === self::POLICY_LONGTEXT) {
            // ---- Rescue pass 1: disable JIT + raise backtrack budget.
            // JIT stack exhaustion and interpreter backtrack exhaustion have
            // different thresholds; retrying without JIT under a larger budget
            // preserves exact pattern semantics for legitimate long input.
            $noJitPattern = self::patternWithoutJit($pattern);
            $savedLimit = self::iniGetSafe('pcre.backtrack_limit');
            self::iniSetSafe('pcre.backtrack_limit', (string) self::$rescueBacktrackLimit);
            try {
                $rescued = $invoke($noJitPattern, $subject);
            } catch (Exception $e) {
                $rescued = null;
            }
            self::iniSetSafe('pcre.backtrack_limit', $savedLimit);

            if (preg_last_error() === PREG_NO_ERROR) {
                return $rescued;
            }

            // ---- Rescue pass 2: illegal UTF-8 with the /u modifier.
            // Invalid byte sequences make every /u pattern return false;
            // replace invalid sequences with U+FFFD and retry.
            if ($firstError === PREG_BAD_UTF8_ERROR || $firstError === PREG_BAD_UTF8_OFFSET_ERROR) {
                $cleanSubject = self::scrubUtf8Deep($subject);
                try {
                    $rescued = $invoke($noJitPattern, $cleanSubject);
                } catch (Exception $e) {
                    $rescued = null;
                }
                if (preg_last_error() === PREG_NO_ERROR) {
                    return $rescued;
                }
            }

            // ---- Rescue pass 3: linear-time, backtracking-free fallback.
            if (self::passesLinearFallback($subject)) {
                if ($benign !== null) {
                    return call_user_func($benign, $subject);
                }
                // match-family: no evidence of a hit => report "no match",
                // which is the benign branch for blacklist call sites.
                return 0;
            }
            // Suspicious content while the regex engine is unavailable:
            // fail closed even in long-text mode.
            throw self::buildException($firstError, $pattern, $subject, $fnName, true);
        }

        // POLICY_DENY: explicit default refusal.
        throw self::buildException($firstError, $pattern, $subject, $fnName, false);
    }

    /**
     * @param integer $code
     * @param mixed   $pattern
     * @param mixed   $subject
     * @param string  $fnName
     * @param boolean $afterRescue
     * @return RegexGuardException
     */
    private static function buildException($code, $pattern, $subject, $fnName, $afterRescue)
    {
        $name = self::errorName($code);
        $detail = function_exists('preg_last_error_msg') ? preg_last_error_msg() : $name;
        $preview = self::previewPattern($pattern);
        $len = self::subjectLen($subject);

        $msg = sprintf(
            '[RegexGuard] %s() failed with %s (%s)%s. input=%d bytes, jit=%s, backtrack_limit=%s. Request denied (fail-closed).',
            $fnName,
            $name,
            $detail,
            $afterRescue ? ' after long-text rescue passes' : '',
            $len,
            var_export(ini_get('pcre.jit'), true),
            var_export(ini_get('pcre.backtrack_limit'), true)
        );

        return new RegexGuardException($code, $name, $msg, $preview, $len);
    }

    /* ------------------------------------------------------------------ *
     * Rescue helpers                                                      *
     * ------------------------------------------------------------------ */

    /**
     * Prepend the (*NO_JIT) backtracking control verb to every pattern
     * string while preserving delimiter and modifiers.
     *
     * @param mixed $pattern
     * @return mixed
     */
    public static function patternWithoutJit($pattern)
    {
        if (is_array($pattern)) {
            $out = array();
            foreach ($pattern as $k => $p) {
                $out[$k] = is_string($p) ? self::insertNoJitVerb($p) : $p;
            }
            return $out;
        }
        if (is_string($pattern)) {
            return self::insertNoJitVerb($pattern);
        }
        return $pattern;
    }

    /**
     * @param string $pattern
     * @return string
     */
    private static function insertNoJitVerb($pattern)
    {
        if (strpos($pattern, '(*NO_JIT)') !== false) {
            return $pattern;
        }
        if (!isset($pattern[0])) {
            return $pattern;
        }
        $open = $pattern[0];
        $pairs = array('(' => ')', '[' => ']', '{' => '}', '<' => '>');
        $close = isset($pairs[$open]) ? $pairs[$open] : $open;

        // Find the closing delimiter, respecting backslash escapes.
        $len = strlen($pattern);
        $i = 1;
        while ($i < $len) {
            $ch = $pattern[$i];
            if ($ch === '\\' && $i + 1 < $len) {
                $i += 2;
                continue;
            }
            if ($ch === $close) {
                return substr($pattern, 0, $i + 1) . '(*NO_JIT)' . substr($pattern, $i + 1);
            }
            $i++;
        }
        // Unparseable pattern: leave it untouched, the engine will error again
        // and the guard still fails closed.
        return $pattern;
    }

    /**
     * Replace invalid UTF-8 byte sequences with U+FFFD, recursively over
     * arrays. Uses mbstring/iconv when available, a built-in byte-level
     * validator otherwise so no extension is mandatory.
     *
     * @param mixed $subject
     * @return mixed
     */
    public static function scrubUtf8Deep($subject)
    {
        if (is_array($subject)) {
            $out = array();
            foreach ($subject as $k => $v) {
                $out[$k] = self::scrubUtf8Deep($v);
            }
            return $out;
        }
        if (!is_string($subject)) {
            return $subject;
        }
        if (function_exists('mb_convert_encoding')) {
            $scrubbed = @mb_convert_encoding($subject, 'UTF-8', 'UTF-8');
            if (is_string($scrubbed)) {
                return $scrubbed;
            }
        }
        if (function_exists('iconv')) {
            $scrubbed = @iconv('UTF-8', 'UTF-8//IGNORE', $subject);
            if (is_string($scrubbed)) {
                return $scrubbed;
            }
        }
        return self::manualScrubUtf8($subject);
    }

    /**
     * Byte-level UTF-8 validator; invalid bytes become EF BF BD (U+FFFD).
     *
     * @param string $s
     * @return string
     */
    private static function manualScrubUtf8($s)
    {
        static $replacement = "\xef\xbf\xbd";
        $len = strlen($s);
        $out = '';
        $i = 0;
        while ($i < $len) {
            $b = ord($s[$i]);
            if ($b < 0x80) {
                $out .= $s[$i];
                $i++;
                continue;
            }
            if (($b & 0xE0) === 0xC0) {
                $seqLen = 2;
            } elseif (($b & 0xF0) === 0xE0) {
                $seqLen = 3;
            } elseif (($b & 0xF8) === 0xF0) {
                $seqLen = 4;
            } else {
                $out .= $replacement;
                $i++;
                continue;
            }
            if ($i + $seqLen > $len) {
                $out .= $replacement;
                break;
            }
            $valid = true;
            for ($j = 1; $j < $seqLen; $j++) {
                if ((ord($s[$i + $j]) & 0xC0) !== 0x80) {
                    $valid = false;
                    break;
                }
            }
            // Reject overlong encodings and surrogates.
            if ($valid) {
                if ($seqLen === 2 && $b < 0xC2) {
                    $valid = false;
                } elseif ($seqLen === 3 && $b === 0xE0 && ord($s[$i + 1]) < 0xA0) {
                    $valid = false;
                } elseif ($seqLen === 3 && $b === 0xED && ord($s[$i + 1]) > 0x9F) {
                    $valid = false;
                } elseif ($seqLen === 4 && $b === 0xF0 && ord($s[$i + 1]) < 0x90) {
                    $valid = false;
                } elseif ($seqLen === 4 && $b === 0xF4 && ord($s[$i + 1]) > 0x8F) {
                    $valid = false;
                } elseif ($seqLen === 4 && $b > 0xF4) {
                    $valid = false;
                }
            }
            if ($valid) {
                $out .= substr($s, $i, $seqLen);
                $i += $seqLen;
            } else {
                $out .= $replacement;
                $i++;
            }
        }
        return $out;
    }

    /**
     * Backtracking-free content check used only as the last long-text
     * resort: control characters + configured literal needles.
     *
     * @param mixed $subject
     * @return boolean true = content looks benign, false = deny
     */
    public static function passesLinearFallback($subject)
    {
        if (is_array($subject)) {
            foreach ($subject as $v) {
                if (!self::passesLinearFallback($v)) {
                    return false;
                }
            }
            return true;
        }
        if (!is_string($subject)) {
            return true;
        }
        if (strpbrk($subject, self::$controlCharBlacklist) !== false) {
            return false;
        }
        foreach (self::$longTextNeedles as $needle) {
            if ($needle !== '' && stristr($subject, $needle) !== false) {
                return false;
            }
        }
        return true;
    }

    /* ------------------------------------------------------------------ *
     * Small utilities                                                     *
     * ------------------------------------------------------------------ */

    /**
     * @param mixed $pattern
     * @return string
     */
    private static function previewPattern($pattern)
    {
        if (is_array($pattern)) {
            $parts = array();
            foreach ($pattern as $p) {
                $parts[] = is_scalar($p) ? (string) $p : gettype($p);
            }
            $text = implode(', ', $parts);
        } else {
            $text = is_scalar($pattern) ? (string) $pattern : gettype($pattern);
        }
        if (strlen($text) > 200) {
            $text = substr($text, 0, 197) . '...';
        }
        return $text;
    }

    /**
     * @param mixed $subject
     * @return integer
     */
    private static function subjectLen($subject)
    {
        if (is_string($subject)) {
            return strlen($subject);
        }
        if (is_array($subject)) {
            $total = 0;
            foreach ($subject as $v) {
                $total += self::subjectLen($v);
            }
            return $total;
        }
        return 0;
    }

    private static function iniGetSafe($key)
    {
        $val = ini_get($key);
        return $val === false ? '' : $val;
    }

    private static function iniSetSafe($key, $value)
    {
        if (function_exists('ini_set')) {
            $old = ini_set($key, $value);
            return $old === false ? '' : $old;
        }
        return '';
    }
}
