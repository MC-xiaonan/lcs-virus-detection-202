<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

interface Provider
{
    public function name(): string;

    /** Returns null only when the provider has no report for this SHA-256. */
    public function lookup(string $sha256): ?array;

    /** Returns a normalized pending report, including analysis_id. */
    public function upload(string $path, string $name): array;

    /** Returns a normalized pending, done, or failed report. */
    public function poll(string $analysisId): array;
}
