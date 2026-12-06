<?php
/** Dependency-free unit tests for local quota locking and private temporary lifecycle. */
namespace Flarum\Foundation {
    final class Paths {
        public function __construct(public string $storage,public string $public) {}
    }
}
namespace {
    require __DIR__.'/../src/Scanning/ScanException.php';
    require __DIR__.'/../src/PrivateStorage.php';
    require __DIR__.'/../src/RateLimiter.php';
    use XN\LcsVirusDetection\{PrivateStorage,RateLimiter};
    use XN\LcsVirusDetection\Scanning\ScanException;
    function check(bool $v,string $message): void { if (!$v) throw new \RuntimeException($message); }
    $root=sys_get_temp_dir().'/lcs-unit-'.bin2hex(random_bytes(8));
    mkdir($root,0700); mkdir($root.'/public',0700); mkdir($root.'/storage',0700);
    try {
        $store=new PrivateStorage(new \Flarum\Foundation\Paths($root.'/storage',$root.'/public'));
        $file=$store->temporary(); file_put_contents($file,'<?php echo "must-not-execute";');
        check(is_file($file),'Temporary exists');
        check(!str_starts_with($file,$root.'/public/'),'Outside web root');
        check(!str_ends_with($file,'.php'),'No user-controlled PHP extension');
        $store->remove($file); check(!file_exists($file),'Immediate deletion');
        $old=$store->temporary(); touch($old,time()-3700);
        check($store->prune()===1 && !file_exists($old),'Orphan cleaned');
        try { $store->remove($root.'/unrelated'); throw new \RuntimeException('Unsafe path was accepted'); } catch (\LogicException $expected) {}
        $rl=new RateLimiter($store);
        $rl->take([['global',2,60],['day',5,86400]]);
        $rl->take([['global',2,60],['day',5,86400]]);
        try { $rl->take([['global',2,60],['day',5,86400]]); throw new \RuntimeException('Quota exceeded'); }
        catch (ScanException $e) { check($e->httpStatus===429 && $e->retryAfter>0,'Quota gives429 and retry'); }
        try { new PrivateStorage(new \Flarum\Foundation\Paths($root.'/public/storage',$root.'/public')); throw new \RuntimeException('Public storage accepted'); }
        catch (ScanException $e) { check($e->httpStatus===503,'Fail closed inside web root'); }
        echo "Backend quota/storage unit tests passed.\n";
    } finally {
        // Only remove the exact fresh random test root created above.
        $it=new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root,\FilesystemIterator::SKIP_DOTS),\RecursiveIteratorIterator::CHILD_FIRST);
        foreach($it as $p) { if ($p->isDir()) rmdir($p->getPathname()); else unlink($p->getPathname()); }
        rmdir($root);
    }
}
