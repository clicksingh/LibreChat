#!/usr/bin/env python3
"""Operator-only recovery for a demonstrably dead, not-yet-restarted CBHR worker.
Never automatically infer death from Redis timeout, or clear replacement receipts.
Requires a stopped sole API, restart disabled, private Redis, and explicit review.
"""
import argparse,datetime,fcntl,json,os,re,subprocess,tempfile
from pathlib import Path

BASE=Path('/opt/cbhr-ai/ops/generation-admission')
ROOT=Path(__file__).resolve().parent
EVIDENCE=Path('/opt/cbhr-ai/backups/crash-recovery-evidence')
NETWORK='librechat_default'
KNOWN={'chat-mongodb','ultrasearch-ultrasearch-mcp-1','rag_api','chat-meilisearch',
       'vectordb','aibridge','redis','litellm-db','litellm','cbhr-admin'}
def inspect(name):
    return json.loads(subprocess.check_output(['docker','inspect',name]))[0]
def ms(s):
    return int(datetime.datetime.fromisoformat(s[:26].replace('Z','')+'+00:00').timestamp()*1000)
def proof(container_id,epoch):
    d=inspect('LibreChat'); st=d['State']; l=d['Config']['Labels']
    if d['Id']!=container_id or st['Running'] or st['Restarting'] or st['Status']!='exited':
        raise RuntimeError('exact original LibreChat container is not proven stopped')
    if d['HostConfig']['RestartPolicy']['Name']!='no':
        raise RuntimeError('disable automatic restart of the stopped owner during recovery')
    if l.get('com.docker.compose.project')!='librechat' or l.get('com.docker.compose.service')!='api':
        raise RuntimeError('unexpected production owner')
    start,end=ms(st['StartedAt']),ms(st['FinishedAt'])
    if not start<=epoch<=end:
        raise RuntimeError('epoch outside proven owner lifetime; investigate previous owner separately')
    net=json.loads(subprocess.check_output(['docker','network','inspect',NETWORK]))[0]
    members={x['Name'] for x in (net['Containers'] or {}).values()}
    if 'redis' not in members or not members<=KNOWN:
        raise RuntimeError('unexpected live Redis network member; cannot prove single owner')
    r=inspect('redis')
    if not r['State']['Running'] or r['HostConfig']['PortBindings']:
        raise RuntimeError('Redis is not the expected private service')
    for cid in subprocess.check_output(['docker','ps','-q'],text=True).splitlines():
        x=inspect(cid)
        if any(m.get('Source')==str(BASE) for m in x.get('Mounts',[])):
            raise RuntimeError('another live container shares the generation admission directory')
    env=dict(v.split('=',1) for v in d['Config']['Env'] if '=' in v)
    if env.get('REDIS_URI')!='redis://redis:6379':
        raise RuntimeError('production Redis URI changed; inspect before recovery')
    return d,{'containerId':container_id,'startedAt':start,'finishedAt':end}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--owner-container-id',required=True)
    p.add_argument('--stream-id',required=True)
    p.add_argument('--epoch',type=int,required=True)
    p.add_argument('--reviewed-uncertain-effects',action='store_true',required=True)
    a=p.parse_args()
    if not re.fullmatch('[0-9a-f]{64}',a.owner_container_id) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',a.stream_id):
        raise RuntimeError('invalid coordinates')
    with (BASE/'operator.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d,dead=proof(a.owner_container_id,a.epoch)
        marker=BASE/'closed'
        marker.mkdir() # never take over an existing maintenance fence implicitly
        EVIDENCE.mkdir(mode=0o700, exist_ok=True)
        evidence=Path(tempfile.mkdtemp(prefix='dead-owner-',dir=EVIDENCE))
        # Same uid as the API. No real account credentials are written here.
        d,dead=proof(a.owner_container_id,a.epoch)
        cmd=['docker','run','--rm','--network',NETWORK,'--user','1000:1000',
             '-e','REDIS_URI=redis://redis:6379','-e','USE_REDIS=true',
             '-e','CBHR_DEAD_OWNER_PROOF='+json.dumps(dead),
             '-v',str(ROOT/'recover-exact-epoch.cjs')+':/recover.cjs:ro',
             '-v',str(evidence)+':/recovery-evidence','--entrypoint','node',
             d['Config']['Image'],'/recover.cjs',a.stream_id,str(a.epoch)]
        subprocess.run(cmd,check=True)
        print('RECOVERY_RECEIPT',evidence)
        print('Fence retained. Check every other epoch and stale admission lease, restore intended restart policy, start API, verify health, then explicitly reopen.')
if __name__=='__main__':
    main()
