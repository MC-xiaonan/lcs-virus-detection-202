<?php

declare(strict_types=1);

namespace XN\LcsVirusDetection\Scanning;

use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

abstract class AbstractProvider implements Provider
{
    private const MAX_RESPONSE_BYTES = 2097152;
    private readonly \Closure $beforeRequest;

    public function __construct(
        protected readonly ClientInterface $http,
        private readonly string $key,
        callable $beforeRequest,
    ) {
        $this->beforeRequest = \Closure::fromCallable($beforeRequest);
    }

    /** Only subclasses supply fixed HTTPS roots; no provider-supplied URL is followed. */
    protected function request(string $method, string $url, array $options = [], bool $allowMissing = false): ?array
    {
        if ($this->key === '' || preg_match('/[\r\n]/', $this->key)) {
            throw new ScanException('The scan provider is not configured.', 503);
        }
        $options['headers'] = array_merge($options['headers'] ?? [], [
            $this->name() === 'virustotal' ? 'x-apikey' : 'apikey' => $this->key,
            'Accept' => 'application/json',
        ]);
        $options = array_merge($options, [
            'allow_redirects' => false, 'http_errors' => false,
            'timeout' => 60, 'connect_timeout' => 10, 'read_timeout' => 30,
            'stream' => true, 'verify' => true, 'debug' => false,
            'cookies' => false,
        ]);
        // Outside the HTTP catch: quota/locking failures must propagate unchanged.
        ($this->beforeRequest)($this->name());
        try {
            $response = $this->http->request($method, $url, $options);
        } catch (GuzzleException $e) {
            throw new ScanException('The scan provider could not be reached.', 502);
        }
        $body = $response->getBody();
        try {
            $status = $response->getStatusCode();
            if ($allowMissing && $status === 404) {
                return null;
            }
            if ($status < 200 || $status >= 300) {
                $retry = $response->getHeaderLine('Retry-After');
                $retryAfter = null;
                if (preg_match('/^\d{1,8}$/D', $retry)) {
                    $retryAfter = min(86400, (int) $retry);
                } elseif (strlen($retry) <= 128 && ($date = strtotime($retry)) !== false) {
                    $retryAfter = min(86400, max(0, $date - time()));
                }
                throw new ScanException(
                    $status === 429 ? 'The scan provider rate limit was reached.' : 'The scan provider rejected the request.',
                    $status === 429 ? 429 : ($status === 401 || $status === 403 ? 503 : 502),
                    $retryAfter,
                );
            }
            if ((int) $response->getHeaderLine('Content-Length') > self::MAX_RESPONSE_BYTES) {
                throw new ScanException('The scan provider response was too large.');
            }
            $json = '';
            while (!$body->eof()) {
                $chunk = $body->read(min(8192, self::MAX_RESPONSE_BYTES + 1 - strlen($json)));
                if ($chunk === '') {
                    if (!$body->eof()) {
                        throw new ScanException('The scan provider response was incomplete.');
                    }
                    break;
                }
                $json .= $chunk;
                if (strlen($json) > self::MAX_RESPONSE_BYTES) {
                    throw new ScanException('The scan provider response was too large.');
                }
            }
            try {
                $decoded = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
            } catch (\JsonException $e) {
                throw new ScanException('The scan provider returned invalid JSON.');
            }
            if (!is_array($decoded)) {
                throw new ScanException('The scan provider returned an invalid report.');
            }
            return $decoded;
        } catch (ScanException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new ScanException('The scan provider response could not be read.');
        } finally {
            $body->close();
        }
    }

    protected function hash(string $sha256): string
    {
        if (!preg_match('/^[a-fA-F0-9]{64}$/D', $sha256)) {
            throw new ScanException('A valid SHA-256 is required.', 422);
        }
        return strtolower($sha256);
    }

    protected function id(string $id): string
    {
        if ($id === '' || strlen($id) > 512 || preg_match('/[^A-Za-z0-9_:=+\/-]/', $id)) {
            throw new ScanException('The analysis identifier is invalid.', 422);
        }
        return $id;
    }

    protected function openUpload(string $path, int $maxBytes = 33554432)
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new ScanException('The upload file is unavailable.', 422);
        }
        $size = filesize($path);
        if ($size === false || $size < 1 || $size > $maxBytes) {
            throw new ScanException('The upload file is empty or exceeds the provider limit.', 422);
        }
        $stream = @fopen($path, 'rb');
        if ($stream === false) {
            throw new ScanException('The upload file could not be opened.', 422);
        }
        return $stream;
    }

    protected function filename(string $name): string
    {
        $name = basename(str_replace('\\', '/', $name));
        $name = preg_replace('/[^A-Za-z0-9._-]/', '_', $name) ?? '';
        return $name === '' ? 'upload.bin' : substr($name, 0, 180);
    }

    protected static function text(mixed $value, int $limit = 256): ?string
    {
        if (!is_string($value) && !is_int($value)) {
            return null;
        }
        return substr(preg_replace('/[\x00-\x1F\x7F]/', '', (string) $value) ?? '', 0, $limit);
    }

    protected static function count(mixed $value): int
    {
        return is_int($value) && $value > 0 ? min(10000, $value) : 0;
    }

    protected static function date(mixed $value): ?string
    {
        if (is_int($value) && $value > 0 && $value <= 253402300799) {
            return gmdate('c', $value);
        }
        if (is_string($value) && strlen($value) <= 64 && preg_match('/^\d{4}-\d{2}-\d{2}T/', $value)) {
            $time = strtotime($value);
            return $time !== false ? gmdate('c', $time) : null;
        }
        return null;
    }

    protected function report(string $status, ?string $id = null): array
    {
        $report = [
            'provider' => $this->name(), 'status' => $status,
            'stats' => array_fill_keys(['malicious', 'suspicious', 'undetected', 'harmless', 'unsupported', 'timeout', 'failure'], 0),
            'details' => [], 'metadata' => [], 'scanned_at' => null,
        ];
        if ($id !== null) {
            $report['analysis_id'] = $id;
        }
        return $report;
    }
}
