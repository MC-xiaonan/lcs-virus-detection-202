<?php

declare(strict_types=1);

// Run: php src/Scanning/tests/run.php (no framework or live requests).
// With Composer dependencies installed, also exercises providers through Guzzle MockHandler.
use XN\LcsVirusDetection\Scanning\Assessment;
use XN\LcsVirusDetection\Scanning\MetaDefenderProvider;
use XN\LcsVirusDetection\Scanning\ScanException;
use XN\LcsVirusDetection\Scanning\VirusTotalProvider;

$autoload = dirname(__DIR__, 3).'/vendor/autoload.php';
if (is_file($autoload)) { require_once $autoload; }
foreach (['Provider', 'ScanException', 'AbstractProvider', 'VirusTotalProvider', 'MetaDefenderProvider', 'Assessment'] as $class) {
    require_once dirname(__DIR__).'/'.$class.'.php';
}
function check(bool $ok, string $message): void {
    if (!$ok) { throw new RuntimeException($message); }
}
function report(array $stats, string $status = 'done', array $metadata = []): array {
    return ['provider' => 'virustotal', 'status' => $status, 'metadata' => $metadata, 'details' => [],
        'stats' => array_merge(array_fill_keys(['malicious', 'suspicious', 'undetected', 'harmless', 'unsupported', 'timeout', 'failure'], 0), $stats)];
}
check(Assessment::evaluate([])['score'] === null, 'Empty is unknown');
check(Assessment::evaluate([report(['undetected' => 80])])['score'] === 0, 'Conclusive nondetection is low');
check(Assessment::evaluate([report(['malicious' => 1, 'undetected' => 99])])['score'] === 60, 'Malicious floor');
check(Assessment::evaluate([report(['suspicious' => 1, 'undetected' => 99])])['score'] === 30, 'Suspicious floor');
check(Assessment::evaluate([report(['malicious' => 9, 'undetected' => 1])])['level'] === 'critical', 'Critical threshold');
check(Assessment::evaluate([report(['malicious' => 1, 'unsupported' => 999])])['score'] === 100, 'Unsupported cannot dilute');
check(Assessment::evaluate([report(['failure' => 30])])['score'] === null, 'No conclusive engines');
check(Assessment::evaluate([report(['undetected' => 30], 'pending')])['score'] === null, 'Pending is unknown');
check(Assessment::evaluate([report(['undetected' => 30], 'done', ['encrypted' => true])])['score'] === null, 'Encrypted is unknown');
$worst = Assessment::evaluate([report(['malicious' => 1]), report(['undetected' => 10000])]);
check($worst['score'] === 100, 'Other providers never dilute');
check(Assessment::evaluate([report(['undetected' => 3]), report([], 'failed')])['partial'], 'Failed provider is partial');
check(Assessment::evaluate([report(['undetected' => '300'])])['score'] === null, 'Malformed counts not clean');
check(Assessment::evaluate([report(['undetected' => 3, 'timeout' => 1])])['partial'], 'Timeout is partial');
echo "Assessment tests passed.\n";

if (!class_exists(\GuzzleHttp\Handler\MockHandler::class)) {
    echo "Provider tests skipped: install Composer dependencies to enable Guzzle MockHandler.\n";
    exit(0);
}
$fixtures = require __DIR__.'/fixtures.php';
function client(array $responses, array &$history): \GuzzleHttp\Client {
    $handler = \GuzzleHttp\HandlerStack::create(new \GuzzleHttp\Handler\MockHandler($responses));
    $handler->push(\GuzzleHttp\Middleware::history($history));
    return new \GuzzleHttp\Client(['handler' => $handler]);
}
function jsonResponse(array $data): \GuzzleHttp\Psr7\Response {
    return new \GuzzleHttp\Psr7\Response(200, ['Content-Type' => 'application/json'], json_encode($data, JSON_THROW_ON_ERROR));
}
$history = []; $calls = [];
$before = function (string $name) use (&$calls): void { $calls[] = $name; };
$vt = new VirusTotalProvider(client([jsonResponse($fixtures['vt_file']), jsonResponse($fixtures['vt_pending']), new \GuzzleHttp\Psr7\Response(404), new \GuzzleHttp\Psr7\Response(429, ['Retry-After' => '23'], 'SECRET')], $history), 'TEST_KEY', $before);
$r = $vt->lookup(str_repeat('a', 64));
check($r['stats']['timeout'] === 2 && $r['stats']['unsupported'] === 1, 'VT category normalization');
check(!str_contains(json_encode($r), 'DO_NOT_PERSIST'), 'VT allowlisted fields');
check($vt->poll('abc123')['status'] === 'pending', 'VT pending');
check($vt->lookup(str_repeat('b', 64)) === null, '404 miss');
try { $vt->poll('abc123'); throw new RuntimeException('Expected rate limit'); }
catch (ScanException $e) { check($e->httpStatus === 429 && $e->retryAfter === 23 && !str_contains($e->getMessage(), 'SECRET'), 'Safe retry error'); }
check(count($calls) === 4, 'Quota callback for every HTTP request');
check($history[0]['options']['allow_redirects'] === false, 'Redirects disabled');
$history = [];
$md = new MetaDefenderProvider(client([jsonResponse($fixtures['md_clean']), jsonResponse($fixtures['md_encrypted']), jsonResponse($fixtures['md_unknown']), jsonResponse(['data_id' => 'abc123'])], $history), 'TEST_KEY', $before);
$clean = $md->lookup(str_repeat('a', 64));
check($clean['analysis_id'] === 'abc123' && $clean['stats']['undetected'] === 1, 'MD file_id hash result');
check(!str_contains(json_encode($clean), 'DO_NOT_PERSIST'), 'MD allowlisted fields');
$encrypted = $md->poll('abc123');
check($encrypted['status'] === 'failed' && Assessment::evaluate([$encrypted])['score'] === null, 'MD encrypted not clean');
$unknown = $md->poll('abc123');
check($unknown['stats']['failure'] === 1 && $unknown['status'] === 'failed', 'MD unknown not clean');
$uploaded = $md->upload(__FILE__, 'private-original-name.php');
check($uploaded['analysis_id'] === 'abc123', 'MD upload id');
$request = $history[3]['request'];
check($request->getHeaderLine('Content-Type') === 'application/octet-stream', 'MD raw binary content type');
check($request->getHeaderLine('x-filename') === 'sample.bin', 'MD filename privacy');
check((string) $request->getBody() === file_get_contents(__FILE__), 'MD upload is not multipart');
check(count($calls) === 8, 'Callbacks include MD lookup/poll/upload');
echo "Provider tests passed.\n";
