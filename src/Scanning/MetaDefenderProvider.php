<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

final class MetaDefenderProvider extends AbstractProvider
{
    private const ROOT = 'https://api.metadefender.com/v4';

    public function name(): string { return 'metadefender'; }

    public function lookup(string $sha256): ?array
    {
        $data = $this->request('GET', self::ROOT.'/hash/'.$this->hash($sha256), [], true);
        return $data === null ? null : $this->normalize($data);
    }

    public function upload(string $path, string $name): array
    {
        $stream = $this->openUpload($path);
        try {
            // MetaDefender v4 accepts binary bytes, NOT multipart/form-data.
            $data = $this->request('POST', self::ROOT.'/file', [
                'body' => $stream,
                'headers' => ['Content-Type' => 'application/octet-stream', 'x-filename' => 'sample.bin'],
            ]);
        } finally {
            if (is_resource($stream)) { fclose($stream); }
        }
        $id = $data['data_id'] ?? $data['file_id'] ?? null;
        if (!is_string($id)) { throw new ScanException('The scan provider omitted the analysis identifier.'); }
        return $this->report('pending', $this->id($id));
    }

    public function poll(string $analysisId): array
    {
        $id = $this->id($analysisId);
        return $this->normalize($this->request('GET', self::ROOT.'/file/'.rawurlencode($id)), $id);
    }

    private function normalize(array $data, ?string $id = null): array
    {
        $scan = $data['scan_results'] ?? null;
        if (!is_array($scan)) { throw new ScanException('The scan provider returned an invalid report.'); }
        $responseId = $data['data_id'] ?? $data['file_id'] ?? $id;
        if (is_string($responseId)) { $id = $this->id($responseId); }
        $progress = $scan['progress_percentage'] ?? null;
        $done = (is_int($progress) || is_float($progress)) && $progress >= 100;
        $r = $this->report($done ? 'done' : 'pending', $id);
        if (is_int($progress) || is_float($progress)) { $r['metadata']['progress'] = max(0, min(100, (int) $progress)); }
        $overall = $scan['scan_all_result_i'] ?? null;
        $details = $scan['scan_details'] ?? [];
        $encrypted = false;
        if (is_array($details)) {
            foreach (array_slice($details, 0, 512, true) as $engine => $result) {
                if (!is_array($result)) { continue; }
                $code = $result['scan_result_i'] ?? null;
                // Only explicit no-threat is conclusive non-detection. Unknown, skipped,
                // cleaned, quarantined, encrypted, and future codes are NOT clean votes.
                $category = match ($code) {
                    0 => 'undetected', 1 => 'malicious', 2 => 'suspicious',
                    14 => 'unsupported', default => 'failure',
                };
                if ($code === 12) { $encrypted = true; }
                ++$r['stats'][$category];
                $r['details'][] = ['engine' => self::text($engine), 'category' => $category,
                    'name' => self::text($result['threat_found'] ?? null),
                    'version' => self::text($result['def_version'] ?? $result['engine_version'] ?? null),
                    'updated' => self::text($result['def_time'] ?? null)];
            }
        }
        // Preserve aggregate positive signals, including infected archive contents.
        if ($overall === 1) { $r['stats']['malicious'] = max(1, $r['stats']['malicious']); }
        if ($overall === 2) { $r['stats']['suspicious'] = max(1, $r['stats']['suspicious']); }
        $info = is_array($data['file_info'] ?? null) ? $data['file_info'] : [];
        foreach (['sha256', 'sha1', 'md5', 'file_type_description', 'file_type_extension'] as $field) {
            if (($value = self::text($info[$field] ?? null)) !== null) { $r['metadata'][$field] = $value; }
        }
        if (is_int($info['file_size'] ?? null) && $info['file_size'] >= 0) { $r['metadata']['size'] = $info['file_size']; }
        $encrypted = $encrypted || $overall === 12 || ($info['is_encrypted'] ?? false) === true || ($data['is_encrypted'] ?? false) === true;
        if ($encrypted) {
            $r['metadata']['encrypted'] = true;
            $r['status'] = 'failed';
            $r['error'] = 'The encrypted file could not be conclusively scanned.';
        } elseif ($done && !in_array($overall, [0, 1, 2], true)) {
            $r['status'] = 'failed';
            $r['error'] = 'The provider could not conclusively process this file.';
            $r['metadata']['unprocessable'] = true;
        }
        $total = self::count($scan['total_avs'] ?? null);
        if ($total > 0) {
            $r['metadata']['total_engines'] = $total;
            if (count($r['details']) < $total) { $r['metadata']['incomplete'] = true; }
        }
        $r['scanned_at'] = self::date($scan['start_time'] ?? null);
        return $r;
    }
}
