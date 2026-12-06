# Scanning checks and provider assumptions

Run from the extension root with PHP 8.3:

```sh
php src/Scanning/tests/run.php
```

Assessment checks require only PHP; provider checks additionally use the installed Composer Guzzle dependencies and MockHandler. No live provider requests, credentials or malware files are used. Synthetic response fixtures exercise clean, malicious, pending, encrypted, future/unknown code, quota and privacy behavior. A missing Guzzle installation explicitly skips provider checks. The development Windows workspace did not have a PHP binary, so runtime checks must be run on the target PHP installation; syntax can be checked separately using the parent's PHP parser script.

## Official references consulted

- VirusTotal file object (`last_analysis_stats`, `last_analysis_results`, dates): https://docs.virustotal.com/reference/files.md
- VirusTotal analysis object (queued/in-progress/completed; stats/result categories): https://docs.virustotal.com/reference/analyses-object.md
- VirusTotal upload (multipart file, analysis id, direct endpoint maximum 32 MB): https://docs.virustotal.com/reference/files-scan.md
- OPSWAT official scan documentation was attempted but returned HTTP 405 human verification: https://docs.opswat.com/mdcloud/metadefender-cloud-api-v4-and-v5/v4/scan-a-file
- OPSWAT's own published CLI implementation confirms POST `/file` as raw `application/octet-stream`, `apikey`, `x-filename` and polling GET `/file/{data_id}`: https://github.com/OPSWAT/mdcloud-go/blob/master/pkg/api/file.go
- OPSWAT CLI confirms GET `/hash/{hash}`: https://github.com/OPSWAT/mdcloud-go/blob/master/pkg/api/hash.go

The OPSWAT CLI is an older official implementation, not a claim of live validation of all present-day API schemas. Unknown engine/result codes intentionally fail closed instead of becoming clean votes. Recognized MetaDefender codes are 0 no threat, 1 infected, 2 suspicious, 12 encrypted, 14 unsupported; all other codes remain failure. Completed overall states other than 0/1/2 become failed/unprocessable. Hash reports accept `data_id` or `file_id`. Upload returns a pending normalized report. No response-supplied URL is ever requested.

## Security and integration contract

Both providers inherit the public constructor:

```php
__construct(GuzzleHttp\ClientInterface $http, string $key, callable $beforeRequest)
```

`$beforeRequest($providerName)` runs immediately before **each** actual HTTP request. It must atomically reserve global quota; thrown domain quota exceptions propagate unchanged. No internal retries or redirects occur. Guzzle middleware in an injected client must not add automatic retries or redirects, or log credential headers. Providers use fixed HTTPS roots, verified TLS, explicit bounded timeouts, streaming responses capped at 2 MiB, JSON depth64, at most512 engine detail entries, safe flat allowlisted metadata and safe errors. Credentials are not logged or attached to chained exceptions. User-facing consumers must render all provider text as text, not HTML. MetaDefender sends a constant `sample.bin`; callers should likewise use `sample.bin` for VirusTotal to avoid disclosing the original name.

Direct uploads are limited to32 MiB; VirusTotal's returned large-file upload URLs are deliberately unsupported to keep destinations fixed. `lookup` returns null only on404. `ScanException` exposes readonly `httpStatus` and nullable seconds `retryAfter` (numeric or HTTP-date header, capped24h); its constructor is `(string $message, int $httpStatus = 502, ?int $retryAfter = null)`.

Assessment's formula and thresholds are documented on `Assessment`. Only completed conclusive provider stats contribute; pending/failed/encrypted/unprocessable reports yield no score and set partial. A completed provider can contribute while another remains incomplete, with partial=true. Unsupported/timeout/failure/unknown engines are never denominator votes. No reports, or no conclusive eligible engines, produces null/unknown. The composite takes the maximum provider score to avoid cross-provider dilution. A low score means no current threat votes, never guaranteed safety. User-facing assessment explanations are Chinese.
