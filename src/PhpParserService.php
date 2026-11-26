<?php

declare(strict_types=1);

namespace PregAudit;

use PhpParser\ErrorHandler\Collecting;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\ParentConnectingVisitor;
use PhpParser\Parser;
use PhpParser\ParserFactory;

final class PhpParserService
{
    private Parser $parser;

    public function __construct()
    {
        $this->parser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /**
     * @return array{ast: ?list<Node>, errors: list<string>}
     */
    public function parse(string $source): array
    {
        $handler = new Collecting();
        $ast = $this->parser->parse($source, $handler);
        $errors = [];
        foreach ($handler->getErrors() as $error) {
            $errors[] = $error->getMessageWithColumnInfo(false);
        }

        if ($ast === null) {
            return ['ast' => null, 'errors' => $errors];
        }

        $traverser = new NodeTraverser();
        $traverser->addVisitor(new ParentConnectingVisitor());
        $ast = $traverser->traverse($ast);

        return ['ast' => $ast, 'errors' => $errors];
    }
}
