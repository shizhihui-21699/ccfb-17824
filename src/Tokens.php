<?php
/**
 * Tokens - compatibility layer for token constants that only exist on
 * certain PHP versions. The tool itself runs on PHP 7.4+ but parses code
 * written for much older interpreters, and it must not fatal on an
 * undefined constant.
 *
 * Each constant resolves to the real T_* value when defined, otherwise to
 * -1, which can never equal a real token id.
 */

namespace RegexAudit;

class Tokens
{
    const T_FN = -1;
    const T_COALESCE = -2;
    const T_COALESCE_EQUAL = -3;
    const T_SPACESHIP = -4;
    const T_NULLSAFE_OBJECT_OPERATOR = -5;
    const T_NAME_RELATIVE = -6;
    const T_NAME_QUALIFIED = -7;
    const T_NAME_FULLY_QUALIFIED = -8;
    const T_START_NOWDOC = -9;
    const T_FN_LEGACY = -10;

    /**
     * Resolve a token constant name to its runtime id, or the given
     * sentinel when undefined on this interpreter.
     *
     * @param string  $name
     * @param integer $sentinel
     * @return integer
     */
    public static function id($name, $sentinel = -1000)
    {
        return defined($name) ? constant($name) : $sentinel;
    }

    /**
     * Populate the class constants once, after PHP has tokenized anything.
     * Called lazily by the parser so constants are compared against real ids.
     *
     * @return array<string,integer>
     */
    public static function map()
    {
        static $map = null;
        if ($map !== null) {
            return $map;
        }
        $map = array(
            'T_FN' => self::id('T_FN'),
            'T_COALESCE' => self::id('T_COALESCE'),
            'T_COALESCE_EQUAL' => self::id('T_COALESCE_EQUAL'),
            'T_SPACESHIP' => self::id('T_SPACESHIP'),
            'T_NULLSAFE_OBJECT_OPERATOR' => self::id('T_NULLSAFE_OBJECT_OPERATOR'),
            'T_NAME_RELATIVE' => self::id('T_NAME_RELATIVE'),
            'T_NAME_QUALIFIED' => self::id('T_NAME_QUALIFIED'),
            'T_NAME_FULLY_QUALIFIED' => self::id('T_NAME_FULLY_QUALIFIED'),
            'T_START_NOWDOC' => self::id('T_START_NOWDOC'),
        );
        return $map;
    }
}
