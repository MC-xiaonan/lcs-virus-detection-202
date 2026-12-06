<?php
namespace XN\LcsVirusDetection;

use Flarum\Foundation\Paths;
use XN\LcsVirusDetection\Scanning\ScanException;

final class PrivateStorage
{
    private string $root;
    public function __construct(Paths $paths) {
        $root = $paths->storage.'/lcs-virus-detection';
        if (!is_dir($root) && !mkdir($root,0700,true) && !is_dir($root)) throw new \RuntimeException('Cannot create private LCS storage');
        $this->root = realpath($root) ?: throw new \RuntimeException('Cannot resolve LCS storage');
        $public = realpath($paths->public) ?: throw new \RuntimeException('Cannot resolve web root');
        if ($this->within($this->root,$public)) throw new ScanException('检测存储位于公开目录内，请管理员调整论坛 storage 路径',503);
    }
    private function within(string $path,string $parent): bool { return strcasecmp($path,$parent)===0 || str_starts_with(strtolower($path),strtolower($parent.DIRECTORY_SEPARATOR)); }
    public function lock(string $key,callable $callback): mixed {
        $path=$this->root.'/lock-'.hash('sha256',$key);
        $f=fopen($path,'c+');
        if (!$f) throw new \RuntimeException('Cannot open LCS lock');
        try { if (!flock($f,LOCK_EX)) throw new \RuntimeException('Cannot lock LCS storage'); return $callback($f); }
        finally { flock($f,LOCK_UN); fclose($f); }
    }
    public function temporary(): string {
        $path=tempnam($this->root,'upload-');
        if ($path===false || dirname($path)!==$this->root) throw new \RuntimeException('Cannot allocate private upload');
        chmod($path,0600);
        return $path;
    }
    public function remove(string $path): void {
        if (dirname($path)!==$this->root || !str_starts_with(basename($path),'upload-')) throw new \LogicException('Invalid upload deletion path');
        if (is_file($path) && !unlink($path)) throw new \RuntimeException('Cannot delete private temporary upload');
    }
    public function prune(): int {
        $count=0;
        foreach (glob($this->root.'/upload-*') ?: [] as $path) {
            if (!is_link($path) && is_file($path) && filemtime($path)<time()-3600) { $this->remove($path); $count++; }
        }
        return $count;
    }
}
