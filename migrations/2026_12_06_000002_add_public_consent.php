<?php
use Illuminate\Database\Schema\Builder;
use Illuminate\Database\Schema\Blueprint;
return [
    'up'=>function(Builder $schema) {
        $schema->table('lcs_scan_records',function(Blueprint $t) {
            // Existing private records MUST NOT be published retroactively.
            $t->boolean('public_consent')->default(false)->index();
        });
    },
    'down'=>function(Builder $schema) {
        $schema->table('lcs_scan_records',function(Blueprint $t) {
            $t->dropColumn('public_consent');
        });
    },
];
