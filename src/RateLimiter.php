<?php
namespace XN\LcsVirusDetection;
use XN\LcsVirusDetection\Scanning\ScanException;

final class RateLimiter
{
    public function __construct(private PrivateStorage $storage) {}
    /** One locked read/check/write transaction; all limits are sliding windows. */
    public function take(array $limits): void {
        $this->storage->lock('quotas',function($f) use($limits) {
            rewind($f); $raw=stream_get_contents($f);
            $data=$raw==='' ? [] : json_decode($raw,true,512,JSON_THROW_ON_ERROR);
            $now=time();
            foreach ($data as $key=>$events) {
                $data[$key]=array_values(array_filter($events,fn($t)=>$t>$now-86400));
                if (!$data[$key]) unset($data[$key]);
            }
            foreach($limits as [$key,$max,$window]) {
                $events=array_values(array_filter($data[$key] ?? [],fn($t)=>$t>$now-$window));
                if (count($events)>=$max) throw new ScanException('调用额度已用完，请稍后重试',429,max(1,$events[0]+$window-$now));
            }
            foreach($limits as [$key,$max,$window]) $data[$key][]=$now;
            $json=json_encode($data,JSON_THROW_ON_ERROR); rewind($f);
            if (!ftruncate($f,0) || fwrite($f,$json)!==strlen($json) || !fflush($f)) throw new \RuntimeException('Cannot persist quota');
        });
    }
    public function provider(string $name,string $key,array $config): void {
        $p=$name==='virustotal'?'vt':'md';
        $id=$name.':'.hash('sha256',$key);
        $this->take([[$id.':minute',(int)$config[$p.'_minute'],60],[$id.':day',(int)$config[$p.'_day'],86400]]);
    }
}
