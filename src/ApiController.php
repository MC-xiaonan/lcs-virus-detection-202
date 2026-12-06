<?php
namespace XN\LcsVirusDetection;

use Flarum\Http\RequestUtil;
use Laminas\Diactoros\Response\JsonResponse;
use Psr\Http\Message\{ServerRequestInterface,ResponseInterface};
use Psr\Http\Server\RequestHandlerInterface;
use XN\LcsVirusDetection\Scanning\ScanException;

final class ApiController implements RequestHandlerInterface
{
    public function __construct(private Config $config,private Records $records,private ScanService $scans,private \Psr\Log\LoggerInterface $logger) {}
    public function handle(ServerRequestInterface $request): ResponseInterface {
        try {
            $actor=RequestUtil::getActor($request);
            $path=rtrim($request->getUri()->getPath(),'/');
            $post=$request->getMethod()==='POST';
            if ($request->getMethod()==='GET' && str_ends_with($path,'/lcs-public-scans')) {
                $page=$request->getQueryParams()['page'] ?? 1;
                if (!is_scalar($page) || filter_var($page,FILTER_VALIDATE_INT)===false || $page<1 || $page>10000) throw new ScanException('页码无效',400);
                return $this->response($this->records->publicListing((int)$page));
            }
            if ($request->getMethod()==='GET' && preg_match('~/lcs-public-scans/([a-f0-9-]{36})$~D',$path,$publicMatch)) {
                return $this->response(['record'=>$this->records->publicGet($publicMatch[1])]);
            }
            if ($actor->isGuest()) throw new ScanException('请先登录论坛',401);
            $body=$request->getParsedBody() ?? [];
            if (!is_array($body)) throw new ScanException('请求格式错误',400);
            if (str_ends_with($path,'/lcs-admin/config')) {
                if (!$actor->isAdmin()) throw new ScanException('需要管理员权限',403);
                if ($post) $this->config->save($body);
                return $this->response($this->config->admin());
            }
            if (str_ends_with($path,'/lcs-scans/config')) {
                return $this->response(['max_mb'=>(int)$this->config->values()['max_mb'],'mode'=>$this->config->values()['mode'],'providers'=>$this->config->enabled(),'retention_days'=>15]);
            }
            if (str_ends_with($path,'/lcs-scans')) {
                if ($post) {
                    // Use the actual peer IP: never trust arbitrary X-Forwarded-For supplied by a client.
                    $ip=(string)($request->getServerParams()['REMOTE_ADDR'] ?? 'unknown');
                    $files=$request->getUploadedFiles(); $file=$files['file'] ?? null;
                    if ($file!==null && !$file instanceof \Psr\Http\Message\UploadedFileInterface) throw new ScanException('上传字段无效',400);
                    $r=$this->scans->submit((int)$actor->id,$ip,$body,$file);
                    return $this->response(['record'=>$this->scans->publicRecord($r)],201);
                }
                $query=$request->getQueryParams();
                $all=($query['all'] ?? '')==='1';
                if ($all && !$actor->isAdmin()) throw new ScanException('需要管理员权限',403);
                $page=$query['page'] ?? 1;
                if (!is_scalar($page) || filter_var($page,FILTER_VALIDATE_INT)===false || $page<1 || $page>10000) throw new ScanException('页码无效',400);
                $result=$this->records->listing((int)$actor->id,$all,(int)$page);
                $result['records']=array_map(fn($r)=>$this->scans->publicRecord($r),$result['records']);
                return $this->response($result);
            }
            if (!preg_match('~/lcs-scans/([a-f0-9-]{36})(/refresh)?$~D',$path,$m)) throw new ScanException('接口不存在',404);
            $r=$this->records->get($m[1],(int)$actor->id,$actor->isAdmin());
            if ($post) $r=$this->scans->refresh($r);
            return $this->response(['record'=>$this->scans->publicRecord($r)]);
        } catch (ScanException $e) {
            return $this->response(['errors'=>[['status'=>(string)$e->httpStatus,'code'=>'lcs_scan_error','detail'=>$e->getMessage()]],'error'=>$e->getMessage()],$e->httpStatus,$e->retryAfter ? ['Retry-After'=>(string)$e->retryAfter] : []);
        } catch (\Throwable $e) {
            // Class only: exception messages/traces may contain sample metadata or API credentials.
            $this->logger->error('LCS request failed', ['exception_class'=>get_class($e)]);
            return $this->response(['errors'=>[['status'=>'503','code'=>'lcs_unavailable','detail'=>'检测服务暂不可用，请联系管理员检查服务配置和存储权限']]],503);
        }
    }
    private function response(array $data,int $status=200,array $headers=[]): ResponseInterface {
        return new JsonResponse($data,$status,array_merge(['Cache-Control'=>'no-store, private','X-Content-Type-Options'=>'nosniff'],$headers));
    }
}
