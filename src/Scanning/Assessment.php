<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

/**
 * Heuristic threat indicator, NOT probability and NOT a guarantee of safety.
 * Per completed provider: ceil(100*(malicious + .5*suspicious)/valid engines),
 * capped at 100; any malicious vote floors 60, any suspicious vote floors 30.
 * Valid engines = malicious+suspicious+undetected+harmless. Unsupported,
 * timeout, failure and unrecognized categories never dilute the denominator.
 * Composite = worst eligible provider, never an average. Pending/failed/encrypted
 * providers cannot contribute a clean score; they make the result partial.
 * Levels: 0..29 low, 30..59 suspicious, 60..84 high, 85..100 critical.
 */
final class Assessment
{
    public static function evaluate(array $reports): array
    {
        $scores = [];
        $partial = $reports === [];
        foreach ($reports as $report) {
            if (!is_array($report)) { $partial = true; continue; }
            $metadata = is_array($report['metadata'] ?? null) ? $report['metadata'] : [];
            if (($report['status'] ?? null) !== 'done' || !empty($metadata['encrypted']) || !empty($metadata['unprocessable'])) {
                $partial = true;
                continue;
            }
            $stats = is_array($report['stats'] ?? null) ? $report['stats'] : [];
            $counts = [];
            foreach (['malicious', 'suspicious', 'undetected', 'harmless', 'unsupported', 'timeout', 'failure'] as $key) {
                $v = $stats[$key] ?? null;
                if (!is_int($v) || $v < 0 || $v > 10000) { $partial = true; $v = 0; }
                $counts[$key] = $v;
            }
            $valid = $counts['malicious'] + $counts['suspicious'] + $counts['undetected'] + $counts['harmless'];
            if ($counts['unsupported'] + $counts['timeout'] + $counts['failure'] > 0 || !empty($metadata['incomplete'])) { $partial = true; }
            // Details can reveal future/unknown engine categories absent from stats.
            foreach (is_array($report['details'] ?? null) ? $report['details'] : [] as $detail) {
                if (!is_array($detail) || !in_array($detail['category'] ?? null, ['malicious', 'suspicious', 'undetected', 'harmless'], true)) {
                    $partial = true;
                }
            }
            if ($valid === 0) { $partial = true; continue; }
            $score = min(100, (int) ceil(100 * ($counts['malicious'] + 0.5 * $counts['suspicious']) / $valid));
            if ($counts['malicious'] > 0) { $score = max(60, $score); }
            if ($counts['suspicious'] > 0) { $score = max(30, $score); }
            $scores[] = $score;
        }
        $score = $scores === [] ? null : max($scores);
        $level = match (true) {
            $score === null => 'unknown', $score >= 85 => 'critical',
            $score >= 60 => 'high', $score >= 30 => 'suspicious', default => 'low',
        };
        return ['score' => $score, 'level' => $level, 'partial' => $partial,
            'explanation' => $score === null
                ? '暂无已完成且可作出判断的引擎结果。等待中、失败、加密或不受支持的扫描不能证明文件安全。'
                : '启发式评分取已完成服务商中的最高分：向上取整(100 × (恶意数 + 0.5 × 可疑数) / 有效引擎数)。任一恶意结果至少60分，任一可疑结果至少30分。未知引擎不计作安全结果。本分数不是恶意概率，也不是安全保证。'.($partial ? ' 部分结果不完整。' : '')];
    }
}
