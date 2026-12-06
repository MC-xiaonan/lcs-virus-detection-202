<?php
use Illuminate\Database\Schema\Builder;
use Illuminate\Database\Schema\Blueprint;
return [
    'up'=>function (Builder $schema) {
        $schema->create('lcs_scan_records',function(Blueprint $t) {
            $t->string('id',36)->primary(); $t->unsignedInteger('user_id')->index();
            $t->string('file_name',255)->nullable(); $t->unsignedBigInteger('file_size')->nullable();
            $t->string('sha256',64)->index(); $t->string('mime',255)->nullable();
            $t->string('status',16); $t->longText('reports'); $t->longText('assessment');
            $t->unsignedInteger('created_at'); $t->unsignedInteger('expires_at')->index();
        });
        $schema->create('lcs_scan_secrets',function(Blueprint $t) {
            $t->string('provider',24)->primary(); $t->text('api_key');
        });
        $schema->create('lcs_scan_cache',function(Blueprint $t) {
            $t->string('id',90)->primary(); $t->longText('report'); $t->unsignedInteger('expires_at')->index();
        });
    },
    'down'=>function(Builder $schema) { $schema->dropIfExists('lcs_scan_cache'); $schema->dropIfExists('lcs_scan_secrets'); $schema->dropIfExists('lcs_scan_records'); },
];
