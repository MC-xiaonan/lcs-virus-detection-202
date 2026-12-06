<?php
namespace XN\LcsVirusDetection;

use GuzzleHttp\Client;
use Psr\Http\Message\UploadedFileInterface;
use XN\LcsVirusDetection\Scanning\{Provider,VirusTotalProvider,MetaDefenderProvider,Assessment,ScanException};

final class ScanService
{
    public function __construct(private Config $config,private PrivateStorage $storage,private RateLimiter $limits,private Records $records) {}
    private function provider(string $name): Provider {
        $key=$this->config->key($name);
        if ($key==='') throw new ScanException('检测服务暂不可用，请联系管理员',503);
        $callback=fn()=> $this->limits->provider($name,$key,$this->config->values());
        $http=new Client(['connect_timeout'=>10,'timeout'=>45,'allow_redirects'=>false,'http_errors'=>false]);
        return $name==='virustotal' ? new VirusTotalProvider($http,$key,$callback) : new MetaDefenderProvider($http,$key,$callback);
    }
    public function submit(int $user,string $ip,array $body,?UploadedFileInterface $file): array {
        if (!in_array($body['consent'] ?? false,[true,1,'1'],true)) throw new ScanException('请先确认第三方文件提交与隐私提示',400);
        if (!in_array($body['public_consent'] ?? false,[true,1,'1'],true)) throw new ScanException('请确认文件名、哈希及检测报告将在本站公开展示15天',400);
        $cfg=$this->config->values(); $names=$this->config->enabled();
        if (!$names) throw new ScanException('管理员尚未配置检测服务',503);
        $this->limits->take([['user:'.$user,(int)$cfg['user_day'],86400],['ip:'.hash('sha256',$ip),(int)$cfg['ip_day'],86400]]);
        $this->records->prune(); $this->storage->prune();
        $tmp=null; $size=null; $filename=null; $mime=null;
        try {
            if ($file) {
                if ($file->getError()!==UPLOAD_ERR_OK) throw new ScanException('上传失败或超过服务器上传限制',400);
                $size=$file->getSize();
                if (!$size || $size>(int)$cfg['max_mb']*1048576) throw new ScanException('文件为空或超过 '.$cfg['max_mb'].' MB 限制',400);
                $tmp=$this->storage->temporary();
                $file->moveTo($tmp);
                // Verify actual bytes rather than trusting multipart size metadata.
                $size=filesize($tmp);
                if (!$size || $size>(int)$cfg['max_mb']*1048576) throw new ScanException('实际文件大小超出限制',400);
                $hash=hash_file('sha256',$tmp);
                $mime=(new \finfo(FILEINFO_MIME_TYPE))->file($tmp) ?: 'application/octet-stream';
                $filename=mb_substr(preg_replace('/[\x00-\x1f\x7f\/\\\\]/u','_',mb_convert_encoding($file->getClientFilename() ?? 'file','UTF-8','UTF-8')),0,200);
            } else {
                $hash=$body['sha256'] ?? '';
                if (!is_string($hash) || !preg_match('/^[a-fA-F0-9]{64}$/D',$hash)) throw new ScanException('请输入有效的 SHA-256 哈希',400);
                $hash=strtolower($hash);
            }
            if ($cfg['mode']==='random') { shuffle($names); $names=[$names[0]]; }
            $record=['id'=>$this->uuid(),'user_id'=>$user,'public_consent'=>true,'file_name'=>$filename,'file_size'=>$size,'sha256'=>$hash,'mime'=>$mime,'status'=>'pending','reports'=>[],'assessment'=>[],'created_at'=>time(),'expires_at'=>time()+15*86400];
            foreach ($names as $name) {
                try {
                    $cached=$this->records->cached($name.':'.$hash);
                    if ($cached) { $report=$cached; $report['cached']=true; }
                    else {
                        $provider=$this->provider($name);
                        $report=$provider->lookup($hash);
                        if (!$report) {
                            $report=$tmp ? $provider->upload($tmp,'sample.bin') : ['provider'=>$name,'status'=>'failed','error'=>'未找到该哈希的已知报告；仅哈希查询不会上传文件'];
                        }
                    }
                    if (($report['status'] ?? '')==='done') $this->records->cache($name.':'.$hash,$report,(int)$cfg['cache_hours'],$record['expires_at']);
                } catch (ScanException $e) {
                    $report=['provider'=>$name,'status'=>'failed','error'=>$e->getMessage(),'retry_after'=>$e->retryAfter];
                } catch (\Throwable $e) {
                    // Never log exception strings that may include authentication headers or sample metadata.
                    $report=['provider'=>$name,'status'=>'failed','error'=>'检测服务异常，请稍后重试'];
                }
                $record['reports'][]=$report;
            }
            $record=$this->summarize($record);
            $this->records->create($record);
            return $record;
        } finally {
            if ($tmp!==null) $this->storage->remove($tmp);
        }
    }
    public function refresh(array $record): array {
        return $this->storage->lock('task-bucket:'.substr(hash('sha256',$record['id']),0,2),function() use($record) {
            $record=$this->records->get($record['id'],(int)$record['user_id'],false);
            foreach ($record['reports'] as &$report) {
                if (($report['status'] ?? '')!=='pending') continue;
                if (($report['next_poll_at'] ?? 0)>time()) continue;
                if ($record['created_at']<time()-86400 || ($report['poll_attempts'] ?? 0)>=100) {
                    $report['status']='failed'; $report['error']='检测超过查询期限，请稍后重新使用哈希查询'; continue;
                }
                $report['next_poll_at']=time()+20;
                $report['poll_attempts']=($report['poll_attempts'] ?? 0)+1;
                try {
                    $id=$report['analysis_id'] ?? null;
                    if (!$id) { $report['status']='failed'; $report['error']='上游未返回有效任务标识'; continue; }
                    $updated=$this->provider($report['provider'])->poll($id);
                    unset($report['error'],$report['retry_after']);
                    $report=array_merge($report,$updated,['analysis_id'=>$id,'next_poll_at'=>time()+20]);
                    if ($report['status']==='done') $this->records->cache($report['provider'].':'.$record['sha256'],$report,(int)$this->config->values()['cache_hours'],$record['expires_at']);
                } catch (ScanException $e) {
                    $report['error']=$e->getMessage();
                    $report['next_poll_at']=time()+max(20,$e->retryAfter ?? 60);
                    if (in_array($e->httpStatus,[400,401,403,404],true)) $report['status']='failed';
                } catch (\Throwable $e) { $report['error']='暂时无法取得报告，请稍后重试'; $report['next_poll_at']=time()+60; }
            }
            unset($report);
            $record=$this->summarize($record); $this->records->update($record); return $record;
        });
    }
    private function summarize(array $record): array {
        $statuses=array_column($record['reports'],'status');
        $record['status']=in_array('pending',$statuses,true)?'pending':(count(array_filter($statuses,fn($s)=>$s==='done'))===count($statuses)?'done':(in_array('done',$statuses,true)?'partial':'failed'));
        $record['assessment']=Assessment::evaluate($record['reports']);
        return $record;
    }
    public function publicRecord(array $record): array {
        foreach($record['reports'] as &$report) unset($report['analysis_id'],$report['next_poll_at'],$report['poll_attempts']);
        return $record;
    }
    private function uuid(): string { $b=random_bytes(16); $b[6]=chr((ord($b[6])&15)|64); $b[8]=chr((ord($b[8])&63)|128); $h=bin2hex($b); return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20); }
}
