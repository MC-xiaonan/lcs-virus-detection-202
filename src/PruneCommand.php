<?php
namespace XN\LcsVirusDetection;
use Illuminate\Console\Command;

final class PruneCommand extends Command
{
    protected $signature='lcs:prune';
    protected $description='Delete expired LCS scan records, report cache and orphan temporary uploads';
    public function handle(Records $records,PrivateStorage $storage): int {
        $this->info('Expired records deleted: '.$records->prune().'; orphan uploads deleted: '.$storage->prune());
        return 0;
    }
}
