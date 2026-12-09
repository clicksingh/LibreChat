'use strict';
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {createStreamServices,ioredisClient}=require('/app/packages/api/dist/index.cjs');
const proof=JSON.parse(process.env.CBHR_DEAD_OWNER_PROOF||'null');
const [streamId,rawEpoch]=process.argv.slice(2);
const epoch=Number(rawEpoch);
assert(proof && /^[0-9a-f]{64}$/.test(proof.containerId));
assert(/^[A-Za-z0-9_-]{1,128}$/.test(streamId));
assert(Number.isSafeInteger(epoch)&&epoch>=proof.startedAt&&epoch<=proof.finishedAt);
const archive='/recovery-evidence';
const redis=ioredisClient;
(async()=>{
 assert(redis?.options?.keyPrefix==='::'&&Number(redis.options.db)===0);
 const s=createStreamServices({useRedis:true,redisClient:redis});
 assert.equal(s.isRedis,true);
 const job=await s.jobStore.getJob(streamId);
 assert(job&&job.status==='running'&&job.createdAt===epoch,'exact running epoch not found');
 assert((job.lastActiveAt??epoch)<=proof.finishedAt,'generation activity postdates dead owner');
 assert(!job.replacedJob&&!(job.replacedJobs?.length),'unreconciled predecessor receipts; manual investigation required');
 // Save stream-local raw Redis evidence BEFORE the terminal transition. The
 // private archive stays on the server; never replay tool calls or restore keys
 // automatically. Bound snapshot size and fail closed if the evidence cannot fit.
 const prefix=redis.options.keyPrefix;
 const pattern=prefix+'stream:{'+streamId+'}:*';
 let cursor='0',total=0;
 const snapshots=[];
 do{
   const [next,keys]=await redis.scan(cursor,'MATCH',pattern,'COUNT',100);
   cursor=next;
   for(const key of keys){
     assert(key.startsWith(prefix));
     const local=key.slice(prefix.length);
     const bytes=await redis.dumpBuffer(local);
     if(!bytes)continue;
     total+=bytes.length;
     assert(total<=64*1024*1024,'evidence too large; use manual backup');
     snapshots.push({key,pttl:await redis.pttl(local),dump:bytes.toString('base64')});
   }
 }while(cursor!=='0');
 assert(snapshots.some(x=>x.key===prefix+'stream:{'+streamId+'}:job'),'job snapshot missing');
 const file=path.join(archive,'before-'+streamId+'-'+epoch+'.json');
 const fd=fs.openSync(file,'wx',0o600);
 try{fs.writeFileSync(fd,JSON.stringify({proof,streamId,epoch,snapshots}));fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
 const dirfd=fs.openSync(archive,'r');try{fs.fsyncSync(dirfd)}finally{fs.closeSync(dirfd)}
 const ok=await s.jobStore.transitionStatus(streamId,{from:'running',to:'error',expectCreatedAt:epoch,patch:{completedAt:Date.now(),error:'Previous generation worker terminated unexpectedly. Saved artifacts remain available. Verify interrupted tool effects before starting a new turn.'}});
 assert.equal(ok,true,'epoch CAS refused');
 const current=await s.jobStore.getJob(streamId);
 assert(current?.createdAt===epoch&&current.status==='error');
 console.log('EXACT_DEAD_EPOCH_RECOVERED',streamId,epoch);
})().then(()=>process.exit(0)).catch(e=>{console.error('RECOVERY_REFUSED',e.message);process.exit(1)});
