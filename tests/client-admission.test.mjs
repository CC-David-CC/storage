import test from 'node:test';
import assert from 'node:assert/strict';
import {UserFiles} from '../src/webos_storage/client.mjs';
globalThis.location=new URL('http://127.0.0.1:18000/');
const authority=check=>({check,basePath:'/gateway',publicKey:{},authorize:async()=> 'synthetic-test-authority'});
const deferred=()=>{let resolve;const promise=new Promise(yes=>{resolve=yes;});return {promise,resolve};};
test('restored views share bounded transfers and capture queued resource names',async()=>{
 const before=globalThis.fetch,gate=deferred(),entered=deferred();let active=0,maximum=0;const seen=[];
 globalThis.fetch=async(url,options)=>{
  const value=JSON.parse(options.body);
  if(url.endsWith('/challenge'))return Response.json({nonce:'a'.repeat(43),request_sha256:value.request_sha256});
  active++;maximum=Math.max(active,maximum);seen.push(value.path);if(seen.length===4)entered.resolve();await gate.promise;active--;return Response.json({entries:[]});
 };
 try{
  const client=new UserFiles(authority(()=>{}),{workerUrl:'/verify-worker.mjs'});
  const tasks=['first','second','third','fourth'].map(p=>client.list(p));await entered.promise;
  const mutable={path:'captured'};tasks.push(client.request('list',mutable),client.list('sixth'));mutable.path='changed';
  await Promise.resolve();assert.equal(seen.length,4);gate.resolve();await Promise.all(tasks);
  assert.equal(maximum,4);assert.deepEqual(seen.slice(4).sort(),['captured','sixth']);
 }finally{globalThis.fetch=before;gate.resolve();}
});
test('a session change prevents queued work from obtaining a new grant or dispatching',async()=>{
 const before=globalThis.fetch,gate=deferred(),entered=deferred();let valid=true,uses=0,grants=0;
 globalThis.fetch=async(url,options)=>{
  const value=JSON.parse(options.body);
  if(url.endsWith('/challenge')){grants++;return Response.json({nonce:'a'.repeat(43),request_sha256:value.request_sha256});}
  uses++;if(uses===4)entered.resolve();await gate.promise;return Response.json({entries:[]});
 };
 try{
  const client=new UserFiles(authority(()=>{if(!valid)throw new DOMException('Account changed','AbortError');}),{workerUrl:'/verify-worker.mjs'});
  const tasks=['one','two','three','four'].map(p=>client.list(p));tasks.forEach(p=>p.catch(()=>{}));await entered.promise;
  const queued=client.list('queued');queued.catch(()=>{});valid=false;gate.resolve();
  await Promise.all([...tasks,queued].map(p=>assert.rejects(p,{name:'AbortError'})));assert.equal(uses,4);assert.equal(grants,4);
 }finally{globalThis.fetch=before;gate.resolve();}
});

test('HTTP save errors retain the advertised Retry-After delay',async()=>{
 const before=globalThis.fetch;
 const client=new UserFiles(authority(()=>{}),{workerUrl:'/verify-worker.mjs'});
 try{
  globalThis.fetch=async()=>Response.json({error:'Transfer allowance reached; try later'},
    {status:429,headers:{'Retry-After':'75'}});
  await assert.rejects(client.post('/gateway/upload','{}'),{name:'FileRequestError',status:429,retryAfterMs:75_000});
  const future=new Date(Date.now()+120_000).toUTCString();
  globalThis.fetch=async()=>Response.json({error:'Transfer allowance reached; try later'},
    {status:429,headers:{'Retry-After':future}});
  await assert.rejects(client.post('/gateway/upload','{}'),error=>
    error.status===429&&error.retryAfterMs>=118_000&&error.retryAfterMs<=120_000);
  globalThis.fetch=async()=>Response.json({error:'Transfer allowance reached; try later'},
    {status:429,headers:{'Retry-After':'5, 60'}});
  await assert.rejects(client.post('/gateway/upload','{}'),error=>error.status===429&&error.retryAfterMs===undefined);
 }finally{globalThis.fetch=before;}
});

test('write separately confirms the uploaded project and the exported revision',async()=>{
  const client = new UserFiles(authority(()=>{}),{workerUrl:'/verify-worker.mjs'});
  client.supportsStreamingUpload = async()=>false;
  const upload = new TextEncoder().encode('{ "miles" : 12504 }');
  const canonical = '{"miles": 12504}';
  const checksum = async bytes => [...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))]
    .map(value=>value.toString(16).padStart(2,'0')).join('');
  const sha256 = await checksum(new TextEncoder().encode(canonical));
  const id = 'abeef000-0000-4000-8000-000000000001';
  const receipt = {representation:'generated',uploadBytes:upload.length,uploadSHA256:await checksum(upload),
    bytes:canonical.length,sha256,acceptedRevision:id+'.1'};
  let reply = receipt;
  client.request = async()=>reply;
  assert.notEqual(receipt.uploadSHA256,sha256);
  assert.deepEqual(await client.write('Mileage.fleet',upload),receipt);
  assert.deepEqual(await client.write('Mileage.fleet',upload,sha256,{previousRevision:id+'.1'}),receipt);
  const prior = '1'.repeat(64);
  reply = {...receipt,acceptedRevision:id+'.2'};
  assert.deepEqual(await client.write('Mileage.fleet',upload,prior,{previousRevision:id+'.1'}),reply);
  await assert.rejects(client.write('Mileage.fleet',upload,sha256,{previousRevision:id+'.1'}),{outcome:'unknown'});
  reply = {...reply,convertedFromOpaque:true};
  assert.deepEqual(await client.write('Mileage.fleet',upload,sha256,{previousRevision:id+'.1'}),reply);

  for (const invalid of [{uploadBytes:0},{uploadSHA256:prior},{sha256:'bad'},{bytes:-1},
                         {acceptedRevision:id+'.2'},{acceptedRevision:null}]) {
    reply = {...receipt,...invalid};
    await assert.rejects(client.write('Mileage.fleet',upload),{outcome:'unknown'});
  }
  reply = {bytes:canonical.length,sha256};
  await assert.rejects(client.write('Signed.pdf',upload),{outcome:'unknown'});
  reply = {bytes:upload.length,sha256:receipt.uploadSHA256};
  assert.deepEqual(await client.write('Signed.pdf',upload),reply);
});
