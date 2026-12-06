<?php
namespace XN\LcsVirusDetection;

/** Explicit allowlist: never serialize a database row directly for anonymous readers. */
final class PublicReport
{
    public static function serialize(array $record): array {
        $result=array_intersect_key($record,array_flip(['id','file_name','file_size','sha256','mime','status','created_at','expires_at','assessment']));
        $result['assessment']=array_intersect_key($record['assessment'] ?? [],array_flip(['score','level','partial','explanation']));
        $result['reports']=[];
        foreach ($record['reports'] ?? [] as $report) {
            // Failed services remain visible as status only, not private diagnostic text.
            $safe=array_intersect_key($report,array_flip(['provider','status','stats','scanned_at','cached']));
            $safe['metadata']=array_intersect_key($report['metadata'] ?? [],array_flip(['sha256','sha1','md5','size','type_description','type_extension','file_type_description','file_type_extension','encrypted','unprocessable','incomplete','total_engines','progress']));
            $safe['details']=[];
            foreach ($report['details'] ?? [] as $detail) $safe['details'][]=array_intersect_key($detail,array_flip(['engine','category','name','version','updated']));
            $result['reports'][]=$safe;
        }
        return $result;
    }
}
