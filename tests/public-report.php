<?php
require __DIR__.'/../src/PublicReport.php';
use XN\LcsVirusDetection\PublicReport;
$input=[
    'id'=>'example','user_id'=>42,'username'=>'private-user','public_consent'=>true,
    'file_name'=>'<script>not-executed</script>.exe','sha256'=>str_repeat('a',64),
    'status'=>'partial','created_at'=>1,'expires_at'=>2,
    'assessment'=>['score'=>60,'partial'=>true],
    'reports'=>[['provider'=>'virustotal','status'=>'done','analysis_id'=>'private-task',
        'error'=>'private diagnostic','next_poll_at'=>900,'retry_after'=>30,'poll_attempts'=>2,
        'metadata'=>['sha256'=>str_repeat('a',64),'file_name'=>'private upstream name','api_key'=>'never'],
        'details'=>[['engine'=>'Example','category'=>'malicious','name'=>'Test threat','debug'=>'secret']]]],
];
$result=PublicReport::serialize($input);
function ensure(bool $v,string $m): void { if (!$v) throw new RuntimeException($m); }
ensure(!isset($result['user_id'],$result['username'],$result['public_consent']),'Identity excluded');
foreach(['user_id','username','public_consent'] as $key) ensure(!array_key_exists($key,$result),'No '.$key);
foreach(['analysis_id','error','next_poll_at','retry_after','poll_attempts'] as $key) ensure(!array_key_exists($key,$result['reports'][0]),'No report '.$key);
ensure($result['reports'][0]['metadata']===['sha256'=>str_repeat('a',64)],'Metadata strictly allowlisted');
ensure(!isset($result['reports'][0]['details'][0]['debug']),'Details strictly allowlisted');
ensure($result['file_name']===$input['file_name'],'Filename remains plain text for frontend escaping');
ensure($result['reports'][0]['details'][0]['name']==='Test threat','Public threat retained');
echo "Public report allowlist tests passed.\n";
