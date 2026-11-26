<?php

declare(strict_types=1);

namespace PregAudit;

use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

final class FileFinder
{
    /**
     * @param list<string> $paths
     * @param list<string> $extensions
     * @return list<string>
     */
    public function find(array $paths, array $extensions = ['php', 'inc', 'phtml'], bool $includeVendor = false): array
    {
        $files = [];
        foreach ($paths as $path) {
            if (is_file($path)) {
                $files[] = $path;
                continue;
            }
            if (!is_dir($path)) {
                continue;
            }

            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($path, RecursiveDirectoryIterator::SKIP_DOTS),
            );

            foreach ($iterator as $file) {
                if (!$file->isFile()) {
                    continue;
                }
                $pathName = str_replace('\\', '/', $file->getPathname());
                if (!$includeVendor && preg_match('#/(vendor|node_modules|\.git)/#', $pathName) === 1) {
                    continue;
                }
                $ext = strtolower($file->getExtension());
                if (!\in_array($ext, $extensions, true)) {
                    continue;
                }
                $files[] = $file->getPathname();
            }
        }

        sort($files);

        return array_values(array_unique($files));
    }
}
