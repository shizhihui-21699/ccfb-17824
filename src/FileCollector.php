<?php
/**
 * FileCollector - recursive PHP source discovery with exclusion rules.
 */

namespace RegexAudit;

class FileCollector
{
    /** @var AnalyzerConfig */
    private $config;

    public function __construct(AnalyzerConfig $config)
    {
        $this->config = $config;
    }

    /**
     * @param string[] $paths files or directories
     * @return string[] absolute file paths
     */
    public function collect(array $paths)
    {
        $out = array();
        foreach ($paths as $path) {
            $real = realpath($path);
            if ($real === false) {
                continue;
            }
            if (is_file($real)) {
                if ($this->hasPhpExtension($real)) {
                    $out[$real] = true;
                }
                continue;
            }
            $this->walk($real, $out);
        }
        return array_keys($out);
    }

    private function walk($dir, array &$out)
    {
        $handle = @opendir($dir);
        if ($handle === false) {
            return;
        }
        while (($entry = readdir($handle)) !== false) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $entry;
            if (is_dir($full)) {
                if (in_array($entry, $this->config->excludeDirs, true)) {
                    continue;
                }
                $this->walk($full, $out);
            } elseif (is_file($full) && $this->hasPhpExtension($full)) {
                $out[$full] = true;
            }
        }
        closedir($handle);
    }

    private function hasPhpExtension($path)
    {
        $ext = pathinfo($path, PATHINFO_EXTENSION);
        return in_array(strtolower((string) $ext), $this->config->extensions, true);
    }
}
