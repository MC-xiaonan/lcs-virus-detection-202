<?php
namespace XN\LcsVirusDetection;
use Illuminate\Database\ConnectionInterface;
use XN\LcsVirusDetection\Scanning\ScanException;

final class Records
{
    public function __construct(private ConnectionInterface $db) {}
    public function create(array $record): void { $this->db->table('lcs_scan_records')->insert($this->encode($record)); }
    public function update(array $record): void { $this->db->table('lcs_scan_records')->where('id',$record['id'])->update($this->encode($record)); }
    private function encode(array $r): array { unset($r['username']); foreach(['reports','assessment'] as $k) $r[$k]=json_encode($r[$k],JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE); return $r; }
    private function decode(object $row): array {
        $r=(array)$row;
        foreach(['user_id','created_at','expires_at'] as $k) $r[$k]=(int)$r[$k];
        if ($r['file_size']!==null) $r['file_size']=(int)$r['file_size'];
        foreach(['reports','assessment'] as $k) $r[$k]=json_decode($r[$k],true,512,JSON_THROW_ON_ERROR);
        $r['username']=$this->db->table('users')->where('id',$r['user_id'])->value('username') ?? '已注销用户';
        return $r;
    }
    public function get(string $id,int $user,bool $admin): array {
        if (!preg_match('/^[a-f0-9-]{36}$/D',$id)) throw new ScanException('记录不存在或已过期',404);
        $q=$this->db->table('lcs_scan_records')->where('id',$id)->where('expires_at','>',time());
        if (!$admin) $q->where('user_id',$user);
        $row=$q->first(); if (!$row) throw new ScanException('记录不存在或已过期',404);
        return $this->decode($row);
    }
    public function listing(int $user,bool $all,int $page): array {
        $q=$this->db->table('lcs_scan_records')->where('expires_at','>',time());
        if (!$all) $q->where('user_id',$user);
        $rows=$q->orderByDesc('created_at')->orderBy('id')->offset(($page-1)*20)->limit(21)->get()->all();
        $more=count($rows)>20;
        return ['records'=>array_map(fn($r)=>$this->decode($r),array_slice($rows,0,20)),'has_more'=>$more];
    }
    private function publicQuery(): \Illuminate\Database\Query\Builder {
        return $this->db->table('lcs_scan_records')
            ->select(['id','file_name','file_size','sha256','mime','status','created_at','expires_at','reports','assessment'])
            ->where('public_consent',true)
            ->where('expires_at','>',time())->whereIn('status',['done','partial']);
    }
    private function publicDecode(object $row): array {
        $r=(array)$row;
        foreach(['created_at','expires_at'] as $k) $r[$k]=(int)$r[$k];
        if ($r['file_size']!==null) $r['file_size']=(int)$r['file_size'];
        foreach(['reports','assessment'] as $k) $r[$k]=json_decode($r[$k],true,512,JSON_THROW_ON_ERROR);
        return PublicReport::serialize($r);
    }
    public function publicListing(int $page): array {
        $rows=$this->publicQuery()->orderByDesc('created_at')->orderBy('id')->offset(($page-1)*20)->limit(21)->get()->all();
        return ['records'=>array_map(fn($r)=>$this->publicDecode($r),array_slice($rows,0,20)),'has_more'=>count($rows)>20];
    }
    public function publicGet(string $id): array {
        if (!preg_match('/^[a-f0-9-]{36}$/D',$id)) throw new ScanException('公开报告不存在或已过期',404);
        $row=$this->publicQuery()->where('id',$id)->first();
        if (!$row) throw new ScanException('公开报告不存在或已过期',404);
        return $this->publicDecode($row);
    }
    public function cached(string $id): ?array {
        $r=$this->db->table('lcs_scan_cache')->where('id',$id)->where('expires_at','>',time())->first();
        return $r ? json_decode($r->report,true,512,JSON_THROW_ON_ERROR) : null;
    }
    public function cache(string $id,array $report,int $hours,int $recordExpiry): void {
        // Do not retain filenames supplied by a third-party report in shared cache.
        unset($report['metadata']['file_name'],$report['metadata']['name'],$report['analysis_id']);
        $this->db->table('lcs_scan_cache')->updateOrInsert(['id'=>$id],['report'=>json_encode($report,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE),'expires_at'=>min(time()+$hours*3600,$recordExpiry)]);
    }
    public function prune(): int {
        $this->db->table('lcs_scan_cache')->where('expires_at','<=',time())->delete();
        return $this->db->table('lcs_scan_records')->where('expires_at','<=',time())->delete();
    }
}
