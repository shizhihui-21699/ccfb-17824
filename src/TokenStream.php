<?php
/**
 * TokenStream - thin wrapper around token_get_all that gives every token
 * an absolute byte offset and a uniform [id, text, line, pos] shape.
 *
 * Works in tolerant mode (no TOKEN_PARSE) so legacy PHP syntax that only
 * old interpreters accepted still tokenizes on a modern CLI.
 */

namespace RegexAudit;

class Token
{
    public $id;        // T_* constant, or ord() of the punctuation char
    public $text;
    public $line;
    public $pos;       // absolute byte offset in the source file
    public $end;       // byte offset one past the token

    public function __construct($id, $text, $line, $pos)
    {
        $this->id = $id;
        $this->text = $text;
        $this->line = $line;
        $this->pos = $pos;
        $this->end = $pos + strlen($text);
    }

    public function is($id)
    {
        return $this->id === $id;
    }

    public function isPunct($char)
    {
        return $this->id === ord($char) && $this->text === $char;
    }

    public function isKeyword($keyword)
    {
        return $this->id === constant('T_' . strtoupper($keyword))
            && strcasecmp($this->text, $keyword) === 0;
    }
}

class TokenStream
{
    /** @var Token[] */
    public $tokens = array();
    public $source;

    public function __construct($source)
    {
        $this->source = $source;
        $raw = @token_get_all($source);
        $pos = 0;
        $line = 1;
        foreach ($raw as $t) {
            if (is_array($t)) {
                $tok = new Token($t[0], $t[1], $t[2], $pos);
                $line = $t[2] + substr_count($t[1], "\n");
            } else {
                $tok = new Token(ord($t), $t, $line, $pos);
                $line += substr_count($t, "\n");
            }
            $this->tokens[] = $tok;
            $pos += strlen($tok->text);
        }
    }

    /**
     * @param integer $i
     * @return Token|null
     */
    public function at($i)
    {
        return isset($this->tokens[$i]) ? $this->tokens[$i] : null;
    }

    /**
     * Next non-whitespace/non-comment index at or after $i.
     *
     * @param integer $i
     * @return integer
     */
    public function nextMeaningful($i)
    {
        $n = count($this->tokens);
        while ($i < $n) {
            $id = $this->tokens[$i]->id;
            if ($id !== T_WHITESPACE
                && $id !== T_COMMENT
                && $id !== T_DOC_COMMENT
                && $id !== T_OPEN_TAG
                && $id !== T_CLOSE_TAG
                && $id !== T_INLINE_HTML) {
                return $i;
            }
            $i++;
        }
        return $i;
    }

    /**
     * Previous non-whitespace/non-comment index at or before $i.
     *
     * @param integer $i
     * @return integer
     */
    public function prevMeaningful($i)
    {
        while ($i >= 0) {
            $id = $this->tokens[$i]->id;
            if ($id !== T_WHITESPACE
                && $id !== T_COMMENT
                && $id !== T_DOC_COMMENT
                && $id !== T_OPEN_TAG
                && $id !== T_CLOSE_TAG
                && $id !== T_INLINE_HTML) {
                return $i;
            }
            $i--;
        }
        return $i;
    }

    /**
     * Extract source text between two byte offsets.
     *
     * @param integer $start
     * @param integer $end
     * @return string
     */
    public function slice($start, $end)
    {
        return substr($this->source, $start, $end - $start);
    }

    /**
     * Slice the token index range [$from, $to) into source text.
     *
     * @param integer $from
     * @param integer $to
     * @return string
     */
    public function sliceTokens($from, $to)
    {
        $n = count($this->tokens);
        if ($from >= $n) {
            return '';
        }
        $end = $to <= $n ? $this->tokens[$to - 1]->end : strlen($this->source);
        return substr($this->source, $this->tokens[$from]->pos, $end - $this->tokens[$from]->pos);
    }
}
