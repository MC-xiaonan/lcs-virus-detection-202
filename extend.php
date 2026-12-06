<?php
use Flarum\Extend;
use XN\LcsVirusDetection\{ApiController,PruneCommand};

return [
    (new Extend\Frontend('forum'))
        ->js(__DIR__.'/js/dist/forum.js')
        ->css(__DIR__.'/less/forum.less')
        ->route('/virus-detection','xn-lcs-virus-detection'),
    (new Extend\Frontend('admin'))->js(__DIR__.'/js/dist/admin.js')->css(__DIR__.'/less/forum.less'),
    (new Extend\Routes('api'))
        ->get('/lcs-public-scans','xn.lcs.public.index',ApiController::class)
        ->get('/lcs-public-scans/{id}','xn.lcs.public.show',ApiController::class)
        ->get('/lcs-scans/config','xn.lcs.config',ApiController::class)
        ->get('/lcs-scans','xn.lcs.index',ApiController::class)
        ->post('/lcs-scans','xn.lcs.submit',ApiController::class)
        ->get('/lcs-scans/{id}','xn.lcs.show',ApiController::class)
        ->post('/lcs-scans/{id}/refresh','xn.lcs.refresh',ApiController::class)
        ->get('/lcs-admin/config','xn.lcs.admin.show',ApiController::class)
        ->post('/lcs-admin/config','xn.lcs.admin.save',ApiController::class),
    (new Extend\Console())
        ->command(PruneCommand::class)
        ->schedule(PruneCommand::class,fn($event)=>$event->everyFiveMinutes()->withoutOverlapping()),
];
