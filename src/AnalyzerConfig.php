<?php
/**
 * AnalyzerConfig - tunables for analysis, policy selection and rewriting.
 */

namespace RegexAudit;

class AnalyzerConfig
{
    /**
     * Regex => human label. When a preg call's subject expression or the
     * file path matches, the call is rewritten with POLICY_LONGTEXT so a
     * legitimate long remark/memo is never rejected merely for length.
     *
     * @var array<string,string>
     */
    public $longTextFieldPatterns = array(
        '/remark|remarks|memo|comment|note|notes|description|content|feedback|reason|detail|summary|opinion|essay|report/i' => 'remarks/memo/description style free-text field',
        '/备注|留言|意见|说明|描述|内容|反馈|理由|详情|概述|评语|心得|报告/u' => 'Chinese free-text field name',
        '/(select|choose|course|elective).*(remark|note|comment)/i' => 'course-selection remark',
    );

    /**
     * Lowercase substrings in a subject expression that imply free text.
     *
     * @var string[]
     */
    public $longTextKeywords = array(
        'remark', 'memo', 'comment', 'note', 'description', 'content',
        'feedback', 'reason', 'detail', 'summary',
    );

    /**
     * File extensions scanned.
     *
     * @var string[]
     */
    public $extensions = array('php', 'phtml', 'php3', 'php4', 'php5', 'phps');

    /**
     * Directory basenames skipped during recursive discovery.
     *
     * @var string[]
     */
    public $excludeDirs = array(
        '.git', '.svn', '.hg', 'vendor', 'node_modules', 'runtime',
        'tests', 'test', 'Test', 'Tests',
    );

    /**
     * Path (relative to each rewritten file) used in the inserted
     * require_once statement. Overridable via --runtime-path.
     *
     * @var string
     */
    public $runtimeRelativePath = 'regex_guard.php';

    /**
     * How the runtime is pulled in: 'require' emits require_once,
     * 'comment' emits only a guidance comment (for autoloaded projects).
     *
     * @var string
     */
    public $requireStyle = 'require';

    /**
     * Run php -l on rewritten files when a PHP binary is available.
     *
     * @var boolean
     */
    public $lintAfterRewrite = true;

    /**
     * Only rewrite findings whose policy matches this filter; null = all.
     *
     * @var int[]|null
     */
    public $policyFilter = null;

    /**
     * Print an audit summary line even when no findings exist.
     *
     * @var boolean
     */
    public $verbose = true;

    /**
     * @param array $opts CLI options
     * @return AnalyzerConfig
     */
    public static function fromCli(array $opts)
    {
        $c = new self();
        if (isset($opts['longtext-pattern'])) {
            $c->longTextFieldPatterns = array_merge(
                $c->longTextFieldPatterns,
                array((string) $opts['longtext-pattern'] => 'CLI long-text pattern')
            );
        }
        if (isset($opts['runtime-path'])) {
            $c->runtimeRelativePath = (string) $opts['runtime-path'];
        }
        if (isset($opts['require-style'])) {
            $c->requireStyle = (string) $opts['require-style'];
        }
        if (isset($opts['exclude'])) {
            $c->excludeDirs = array_merge(
                $c->excludeDirs,
                preg_split('/\s*,\s*/', (string) $opts['exclude'])
            );
        }
        if (isset($opts['policy'])) {
            $map = array('deny' => 0, 'longtext' => 1);
            $c->policyFilter = array();
            foreach (preg_split('/\s*,\s*/', (string) $opts['policy']) as $p) {
                if (isset($map[$p])) {
                    $c->policyFilter[] = $map[$p];
                }
            }
        }
        if (isset($opts['no-lint'])) {
            $c->lintAfterRewrite = false;
        }
        if (isset($opts['quiet'])) {
            $c->verbose = false;
        }
        return $c;
    }
}
