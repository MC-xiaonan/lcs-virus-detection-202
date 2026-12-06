// Source-level guardrails only. These are NOT database/HTTP integration tests.
const fs=require('node:fs');const path=require('node:path');const assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');const read=f=>fs.readFileSync(path.join(root,f),'utf8');
const api=read('src/ApiController.php');
assert(api.indexOf("str_ends_with($path,'/lcs-public-scans')")<api.indexOf("if ($actor->isGuest())"),'Public read before authentication guard');
assert(api.includes("$request->getMethod()==='GET' &&"),'Public is read only');
const records=read('src/Records.php');
assert(records.includes("->where('public_consent',true)"));
assert(records.includes("->where('expires_at','>',time())->whereIn('status',['done','partial'])"));
assert(read('migrations/2026_12_06_000002_add_public_consent.php').includes("->default(false)"));
assert(read('src/ScanService.php').includes("$body['public_consent'] ?? false"));
const safe=read('src/PublicReport.php');
assert(safe.includes('array_intersect_key'));
assert(!safe.includes("'user_id'"));assert(!safe.includes("'username'"));assert(!safe.includes("'analysis_id'"));assert(!safe.includes("'error'"));
console.log('PASS: public read/auth ordering, consent/expiry/status filters, private legacy default and explicit projection guardrails (static only).');
