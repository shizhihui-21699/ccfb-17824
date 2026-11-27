<?php
/**
 * Reporter - machine-readable JSON plus a compact human report.
 */

namespace RegexAudit;

class Reporter
{
    /**
     * @param Finding[] $findings
     * @return array
     */
    public function buildJson(array $findings)
    {
        $summary = array(
            'total' => count($findings),
            'vulnerable' => 0,
            'guarded' => 0,
            'already_wrapped' => 0,
            'unresolved' => 0,
            'info' => 0,
            'by_function' => array(),
            'by_file' => array(),
            'longtext_policy' => 0,
            'u_flag' => 0,
            'dynamic_pattern' => 0,
        );
        $rows = array();
        foreach ($findings as $f) {
            $summary[$f->status] = isset($summary[$f->status]) ? $summary[$f->status] + 1 : 1;
            $fn = $f->fnName;
            $summary['by_function'][$fn] = isset($summary['by_function'][$fn])
                ? $summary['by_function'][$fn] + 1 : 1;
            $summary['by_file'][$f->file] = isset($summary['by_file'][$f->file])
                ? $summary['by_file'][$f->file] + 1 : 1;
            if ($f->policy === 1) {
                $summary['longtext_policy']++;
            }
            if ($f->patternUFlag) {
                $summary['u_flag']++;
            }
            if ($f->patternDynamic) {
                $summary['dynamic_pattern']++;
            }
            $rows[] = array(
                'id' => $f->id,
                'file' => $f->file,
                'line' => $f->line,
                'function' => $f->fnName,
                'function_frame' => $f->functionName,
                'status' => $f->status,
                'severity' => $f->severity,
                'context' => $f->context,
                'callee' => $f->calleeRaw,
                'pattern_u_flag' => $f->patternUFlag,
                'pattern_dynamic' => $f->patternDynamic,
                'recommended_policy' => $f->policy === 1 ? 'LONGTEXT' : 'DENY',
                'policy_reason' => $f->policyReason,
                'rewrite_available' => $f->rewriteAvailable,
                'taint_path' => $f->taintPath,
                'message' => $f->message,
                'byte_range' => array($f->startPos, $f->endPos),
            );
        }
        return array('summary' => $summary, 'findings' => $rows);
    }

    /**
     * @param Finding[] $findings
     * @return string
     */
    public function renderText(array $findings)
    {
        $json = $this->buildJson($findings);
        $lines = array();
        $lines[] = 'Regex error-semantics audit';
        $lines[] = str_repeat('-', 72);
        $s = $json['summary'];
        $lines[] = sprintf(
            'total=%d  vulnerable=%d  guarded=%d  wrapped=%d  unresolved=%d  info=%d',
            $s['total'], $s['vulnerable'], $s['guarded'], $s['already_wrapped'],
            $s['unresolved'], $s['info']
        );
        $lines[] = sprintf(
            'longtext-policy calls=%d  /u-flag patterns=%d  dynamic patterns=%d',
            $s['longtext_policy'], $s['u_flag'], $s['dynamic_pattern']
        );
        if (!empty($s['by_function'])) {
            $parts = array();
            foreach ($s['by_function'] as $fn => $count) {
                $parts[] = "$fn=$count";
            }
            $lines[] = 'by function: ' . implode('  ', $parts);
        }
        $lines[] = '';

        foreach ($findings as $f) {
            $color = $this->statusMarker($f->status);
            $policy = $f->policy === 1 ? 'LONGTEXT' : 'DENY';
            $lines[] = sprintf(
                '[%s] %s %s:%d  ctx=%s  policy=%s%s',
                $color,
                $f->fnName,
                $f->file,
                $f->line,
                $f->context,
                $policy,
                $f->patternUFlag ? '  /u' : ''
            );
            $lines[] = '      ' . $f->message;
            if ($f->policy === 1) {
                $lines[] = '      policy reason: ' . $f->policyReason;
            }
            foreach ($f->taintPath as $hop) {
                $lines[] = '      taint: ' . $hop;
            }
            if (!$f->rewriteAvailable) {
                $lines[] = '      (no automatic rewrite - manual review)';
            }
        }
        return implode("\n", $lines) . "\n";
    }

    private function statusMarker($status)
    {
        switch ($status) {
            case Analyzer::STATUS_VULNERABLE:
                return 'VULN';
            case Analyzer::STATUS_GUARDED:
                return 'SAFE';
            case Analyzer::STATUS_ALREADY_WRAPPED:
                return 'WRAP';
            case Analyzer::STATUS_UNRESOLVED:
                return '????';
            default:
                return 'INFO';
        }
    }
}
