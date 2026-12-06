<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

/** Safe domain error. Never attach an HTTP exception containing request headers. */
final class ScanException extends \RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $httpStatus = 502,
        public readonly ?int $retryAfter = null,
    ) {
        parent::__construct($message);
    }
}
