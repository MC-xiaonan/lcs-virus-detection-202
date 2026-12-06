<?php
namespace XN\LcsVirusDetection;

use Flarum\Settings\SettingsRepositoryInterface;
use XN\LcsVirusDetection\Scanning\ScanException;

final class Config
{
    public const DEFAULTS = ['mode'=>'random','max_mb'=>32,'cache_hours'=>24,'vt_minute'=>4,'vt_day'=>500,'md_minute'=>2,'md_day'=>45,'user_day'=>10,'ip_day'=>20];
    public function __construct(private SettingsRepositoryInterface $settings, private \Illuminate\Database\ConnectionInterface $db) {}
    public function values(): array {
        $out = [];
        foreach (self::DEFAULTS as $k=>$v) $out[$k] = $this->settings->get('xn-lcs.'.$k, $v);
        return $out;
    }
    // Kept OUT of Flarum settings: the admin bootstrap serializes settings to the browser.
    public function key(string $provider): string { return (string) ($this->db->table('lcs_scan_secrets')->where('provider',$provider)->value('api_key') ?? ''); }
    public function enabled(): array { return array_values(array_filter(['virustotal','metadefender'], fn($p)=>$this->key($p)!=='')); }
    public function admin(): array { return ['settings'=>$this->values(),'keys'=>['virustotal'=>$this->key('virustotal')!=='','metadefender'=>$this->key('metadefender')!=='']]; }
    public function save(array $body): void {
        $values = $body['settings'] ?? [];
        if (!is_array($values) || !is_array($body['keys'] ?? [])) throw new ScanException('配置格式错误',400);
        $valid = [];
        foreach ($values as $k=>$v) {
            if (!array_key_exists($k,self::DEFAULTS)) throw new ScanException('未知配置项',400);
            if ($k==='mode') { if (!in_array($v,['random','both'],true)) throw new ScanException('检测策略无效',400); $valid[$k]=$v; continue; }
            $max = match($k) {'max_mb'=>32,'cache_hours'=>360,default=>100000};
            if (filter_var($v,FILTER_VALIDATE_INT)===false || $v<1 || $v>$max) throw new ScanException('配置数值超出允许范围：'.$k,400);
            $valid[$k]=(int)$v;
        }
        $keys=[];
        foreach (($body['keys'] ?? []) as $k=>$v) {
            if (!in_array($k,['virustotal','metadefender'],true)) throw new ScanException('未知服务商',400);
            if ($v==='') continue;
            if ($v!==null && (!is_string($v) || !preg_match('/^[A-Za-z0-9._-]{8,512}$/D',$v))) throw new ScanException('API Key 格式无效',400);
            $keys[$k]=$v ?? '';
        }
        foreach ($valid as $k=>$v) $this->settings->set('xn-lcs.'.$k,(string)$v);
        foreach ($keys as $k=>$v) {
            if ($v==='') $this->db->table('lcs_scan_secrets')->where('provider',$k)->delete();
            else $this->db->table('lcs_scan_secrets')->updateOrInsert(['provider'=>$k],['api_key'=>$v]);
        }
    }
}
