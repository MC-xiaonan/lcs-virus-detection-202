<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

final class VirusTotalProvider extends AbstractProvider
{
    private const ROOT = 'https://www.virustotal.com/api/v3';

    public function name(): string { return 'virustotal'; }

    public function lookup(string $sha256): ?array
    {
        $data = $this->request('GET', self::ROOT.'/files/'.$this->hash($sha256), [], true);
        return $data === null ? null : $this->normalize($data, true);
    }

    public function upload(string $path, string $name): array
    {
        // Deliberately use the fixed endpoint only (32 MiB limit), never a returned URL.
        $stream = $this->openUpload($path);
        try {
            $data = $this->request('POST', self::ROOT.'/files', ['multipart' => [[
                'name' => 'file', 'contents' => $stream, 'filename' => $this->filename($name),
                'headers' => ['Content-Type' => 'application/octet-stream'],
            ]]]);
        } finally {
            if (is_resource($stream)) { fclose($stream); }
        }
        $id = $data['data']['id'] ?? null;
        if (!is_string($id)) { throw new ScanException('The scan provider omitted the analysis identifier.'); }
        return $this->report('pending', $this->id($id));
    }

    public function poll(string $analysisId): array
    {
        $id = $this->id($analysisId);
        return $this->normalize($this->request('GET', self::ROOT.'/analyses/'.rawurlencode($id)), false, $id);
    }

    private function normalize(array $data, bool $file, ?string $id = null): array
    {
        $a = $data['data']['attributes'] ?? null;
        if (!is_array($a)) { throw new ScanException('The scan provider returned an invalid report.'); }
        $state = $file ? 'completed' : ($a['status'] ?? null);
        $status = match ($state) { 'completed' => 'done', 'queued', 'in-progress' => 'pending', default => 'failed' };
        $r = $this->report($status, $id);
        if ($status === 'failed') { $r['error'] = 'The provider returned an unsupported analysis state.'; }
        $stats = $a[$file ? 'last_analysis_stats' : 'stats'] ?? [];
        $results = $a[$file ? 'last_analysis_results' : 'results'] ?? [];
        $map = ['malicious' => 'malicious', 'suspicious' => 'suspicious', 'harmless' => 'harmless',
            'undetected' => 'undetected', 'type-unsupported' => 'unsupported', 'timeout' => 'timeout',
            'confirmed-timeout' => 'timeout', 'failure' => 'failure'];
        if (is_array($stats)) {
            foreach ($map as $source => $target) { $r['stats'][$target] += self::count($stats[$source] ?? null); }
        }
        if (is_array($results)) {
            foreach (array_slice($results, 0, 512, true) as $engine => $result) {
                if (!is_array($result)) { continue; }
                $category = is_string($result['category'] ?? null) ? ($map[$result['category']] ?? 'failure') : 'failure';
                $r['details'][] = ['engine' => self::text($result['engine_name'] ?? $engine), 'category' => $category,
                    'name' => self::text($result['result'] ?? null), 'version' => self::text($result['engine_version'] ?? null),
                    'updated' => self::text($result['engine_update'] ?? null)];
            }
        }
        foreach (['sha256', 'sha1', 'md5', 'type_description', 'type_extension'] as $field) {
            if (($value = self::text($a[$field] ?? null)) !== null) { $r['metadata'][$field] = $value; }
        }
        if (is_int($a['size'] ?? null) && $a['size'] >= 0) { $r['metadata']['size'] = $a['size']; }
        $tags = is_array($a['tags'] ?? null) ? $a['tags'] : [];
        if (($a['is_encrypted'] ?? false) === true || in_array('encrypted', $tags, true) || in_array('password-protected', $tags, true)) {
            $r['metadata']['encrypted'] = true;
            $r['status'] = 'failed';
            $r['error'] = 'The encrypted file could not be conclusively scanned.';
        }
        $r['scanned_at'] = self::date($a[$file ? 'last_analysis_date' : 'date'] ?? null);
        return $r;
    }
}
