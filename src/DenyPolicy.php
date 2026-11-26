<?php

declare(strict_types=1);

namespace PregAudit;

final class DenyPolicy
{
    public const EXIT = 'exit';
    public const THROW = 'throw';

    public function __construct(
        public string $mode = self::EXIT,
        public ?string $customStatement = null,
    ) {
    }

    /**
     * @return list<string>
     */
    public function lines(): array
    {
        if ($this->customStatement !== null && trim($this->customStatement) !== '') {
            return [
                trim($this->customStatement, " \t\n\r\0\x0B;") . ';',
                'throw new \\RuntimeException(\'preg-audit: deny-code did not terminate\');',
            ];
        }

        if ($this->mode === self::THROW) {
            return [
                'throw new \\RuntimeException(\'PCRE safety check failed, code=\' . \\preg_last_error(), \\preg_last_error());',
            ];
        }

        return [
            '\\error_log(\'PCRE safety check failed, preg_last_error=\' . \\preg_last_error());',
            'if (!\\headers_sent()) {',
            '    \\http_response_code(400);',
            "    \\header('Content-Type: text/plain; charset=UTF-8');",
            '}',
            'echo "Request rejected: invalid input\\n";',
            'exit(1);',
        ];
    }

    public function compact(): string
    {
        return implode(' ', $this->lines());
    }
}
