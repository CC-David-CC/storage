/** Account files over same-origin HTTPS. Never sends credentials to another URL. */
import {hash, requireThat} from '@webos/accounts/crypto';

const MAX_FILE=128*1024*1024,MAX_RESPONSE=192*1024*1024;
const fileRevision = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[1-9][0-9]{0,18}$/;
function revisionFrom(response) {
  const value = response.headers.get('X-Codi-File-Revision');
  if (value === null) return {};
  requireThat(fileRevision.test(value), 'Invalid accepted file revision');
  return {acceptedRevision:value};
}
export class FileRequestError extends Error{
  constructor(message,status,retryAfter=null){
    super(message);this.name='FileRequestError';this.status=status;
    if(!retryAfter)return;
    const delay=/^[0-9]+$/.test(retryAfter) ? Number(retryAfter)*1000
      : /^[A-Za-z]{3}/.test(retryAfter) ? Date.parse(retryAfter)-Date.now() : NaN;
    if(Number.isSafeInteger(delay)&&delay>=0)this.retryAfterMs=delay;
  }
}
// Keep temporary binary strings small; a 128 MiB file must not create a
// second 128 MiB JavaScript string merely to call atob/btoa.
function encode(bytes){
  const chunks=[],step=24*1024; // divisible by three, so only the last chunk has padding
  for(let offset=0;offset<bytes.length;offset+=step){
    const part=bytes.subarray(offset,offset+step);let binary='';
    for(let i=0;i<part.length;i+=8192)binary+=String.fromCharCode(...part.subarray(i,i+8192));
    chunks.push(btoa(binary));
  }
  return chunks.join('');
}
function decode(text){
  requireThat(typeof text==='string'&&text.length<=Math.ceil(MAX_FILE/3)*4&&text.length%4===0,'Invalid file response');
  const padding=text.endsWith('==')?2:text.endsWith('=')?1:0;
  const size=text.length/4*3-padding;requireThat(size>=0&&size<=MAX_FILE,'File response too large');
  const out=new Uint8Array(size),step=32*1024;let offset=0;
  for(let start=0;start<text.length;start+=step){
    const part=text.slice(start,start+step),raw=atob(part);
    requireThat(btoa(raw)===part,'Noncanonical file response');
    for(let i=0;i<raw.length;i++)out[offset++]=raw.charCodeAt(i);
  }
  requireThat(offset===size,'Invalid file response');return out;
}
// Rolling checksums locate shifted 64 KiB blocks; SHA-256 confirms each match.
// Checksums are hints only: the gateway verifies the whole reconstructed file.
const DELTA_BLOCK=64*1024, DELTA_MOD=65521, DELTA_MAX_OPS=8192, DELTA_MAX_FAILED_HASHES=64;
const hexDigest=async bytes=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('');
// Each file operation owns its worker. Session changes and aborts terminate it.
async function runFileWorker(workerUrl,operation,blob,check=()=>{},signal=null,extra={}){
  check();if(signal?.aborted)throw new DOMException('Cancelled','AbortError');
  const worker=new Worker(workerUrl,{type:'module',name:'codi-file-verify'});
  try{return await new Promise((resolve,reject)=>{
    let settled=false;const finish=(error,value)=>{if(settled)return;settled=true;clearInterval(timer);signal?.removeEventListener('abort',abort);error?reject(error):resolve(value);};
    const abort=()=>finish(new DOMException('Cancelled','AbortError'));
    const timer=setInterval(()=>{try{check()}catch(error){finish(error)}},50);
    try{
      signal?.addEventListener('abort',abort,{once:true});
      worker.onerror=()=>finish(Error('File verification worker failed'));worker.onmessageerror=()=>finish(Error('Invalid verification worker message'));
      worker.onmessage=event=>{try{check();const data=event.data;if(!data||data.operation!==operation||data.error)throw Error('File verification worker failed');if(Object.hasOwn(data,'progress')){requireThat(Number.isSafeInteger(data.progress)&&data.progress>=0&&data.progress<=blob.size,'Invalid worker progress');return}finish(null,data.value)}catch(error){finish(error)}};
      check();if(signal?.aborted)abort();else worker.postMessage({...extra,operation,blob});
    }catch(error){finish(error)}
  })}finally{worker.terminate()}
}
// POSTs need the site's Origin for gateway verification. Limit Referer to the origin.
const POST_REFERRER_POLICY = 'strict-origin';

export class UserFiles{
  #activeRequests=0;
  #requestWaiters=[];
  #queuedRequests=0;
  #queuedBytes=0;
  constructor(authority,{workerUrl=new URL('./vendor/js-sha256/verify-worker.mjs',import.meta.url)}={}){
    requireThat(authority&&typeof authority.check==='function'&&typeof authority.authorize==='function','Authoritative account-files capability required');
    const url=new URL(workerUrl,location.href);requireThat(url.origin===location.origin,'Same-origin verification worker required');
    this.authority=authority;this.base=authority.basePath;this.workerUrl=url;
    this.check();
  }
  check(){this.authority.check();}
  get acceptsBlobWrites(){return true;}
  async captureSnapshot(blob,{signal=null}={}){
    const check=()=>{this.check();if(signal?.aborted)throw new DOMException('Cancelled','AbortError')};check();
    requireThat(['[object Blob]','[object File]'].includes(Object.prototype.toString.call(blob))&&Number.isSafeInteger(blob.size)&&blob.size>=0&&blob.size<=MAX_FILE,'Files are limited to 128 MiB');
    const result=await runFileWorker(this.workerUrl,'capture',blob,check,signal);check();
    requireThat(result&&result.blob instanceof Blob&&result.blob.size===blob.size&&typeof result.sha256==='string'&&/^[0-9a-f]{64}$/.test(result.sha256),'Invalid captured file');return result;
  }
  async post(path,body,{headers={},timeout=15000}={}){
    this.check();
    const response=await fetch(path,{method:'POST',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:POST_REFERRER_POLICY,
      headers:{'Content-Type':'application/json',...headers},body,signal:AbortSignal.timeout(timeout)});
    const reader=response.body.getReader(),chunks=[];let size=0;
    try{
      while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>MAX_RESPONSE)throw Error('File response too large');chunks.push(value);}
    }catch(error){await reader.cancel().catch(()=>{});throw error;}
    const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
    this.check();
    let value;try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{
      if(!response.ok)throw new FileRequestError('File service request failed ('+response.status+')',response.status,response.headers.get('Retry-After'));
      throw Error('Invalid file service response');
    }
    if(!response.ok)throw new FileRequestError(value?.error||'File request failed',response.status,response.headers.get('Retry-After'));
    if (!response.headers.has('X-Codi-File-Revision')) return value;
    return {...value,...revisionFrom(response)};
  }
  async postBinary(path,body,headers){
    this.check();const response=await fetch(path,{method:'POST',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:POST_REFERRER_POLICY,headers:{'Content-Type':'application/json',...headers},body,signal:AbortSignal.timeout(910000)});
    if(!response.ok){let value;try{value=await response.json()}catch{value={}}throw new FileRequestError(value.error||'File request failed',response.status,response.headers.get('Retry-After'));}
    const lengthText=response.headers.get('Content-Length'),sha256=response.headers.get('X-Codi-File-SHA256');
    requireThat(response.headers.get('Content-Type')==='application/octet-stream'&&typeof lengthText==='string'&&/^(0|[1-9][0-9]*)$/.test(lengthText)&&typeof sha256==='string'&&/^[0-9a-f]{64}$/.test(sha256),'Invalid binary file response');
    const size=Number(lengthText);requireThat(Number.isSafeInteger(size)&&size<=MAX_FILE,'Invalid binary file size');
    const data=new Uint8Array(size),reader=response.body.getReader();let offset=0;
    try{while(true){const {done,value}=await reader.read();if(done)break;requireThat(value.length<=size-offset,'Binary file exceeds declared size');data.set(value,offset);offset+=value.length;}}
    catch(error){await reader.cancel().catch(()=>{});throw error;}
    this.check();requireThat(offset===size&&await hexDigest(data)===sha256,'Binary file integrity check failed');this.check();return {data,sha256,...revisionFrom(response)};
  }
  async request(operation,fields={},binary=null,binaryResponse=false){
    this.check();
    const raw=JSON.stringify({resource:'my-files',operation,...fields});requireThat(new TextEncoder().encode(raw).length<=MAX_RESPONSE,'File request too large');
    // Restored app windows share this account service. Keep four transfers in
    // flight, leaving room for another client under the account's eight slots.
    // Capture mutable input before waiting, and never replay a dispatched write.
    if(binary!==null)requireThat((binary instanceof Uint8Array&&binary.length<=MAX_FILE)||(binary instanceof Blob&&binary.size<=MAX_FILE),'Invalid binary upload');
    const size=raw.length*2+(binary?.size??binary?.length??0);
    if(this.#queuedRequests>=16||this.#queuedBytes+size>2*MAX_RESPONSE)throw new FileRequestError('Too many pending account-file operations; wait for the current operations to finish',429);
    const snapshot=binary instanceof Uint8Array?new Blob([binary]):binary;
    this.#queuedRequests++;this.#queuedBytes+=size;
    if(this.#activeRequests<4)this.#activeRequests++;
    else await new Promise(resolve=>this.#requestWaiters.push(resolve));
    try{this.check();return await this.#requestCaptured(operation,raw,snapshot,!!binaryResponse);}
    finally{this.#queuedRequests--;this.#queuedBytes-=size;const next=this.#requestWaiters.shift();if(next)next();else this.#activeRequests--;}
  }
  async #requestCaptured(operation,raw,binary,binaryResponse){
    const requestSha=await hash(raw);
    const challenge=await this.post(this.base+'/challenge',JSON.stringify({key:this.authority.publicKey,request_sha256:requestSha}));
    requireThat(typeof challenge.nonce==='string'&&/^[A-Za-z0-9_-]{43}$/.test(challenge.nonce)&&challenge.request_sha256===requestSha,'Invalid gateway challenge');
    const authorization=await this.authority.authorize(challenge.nonce,requestSha);this.check();
    const mutating=['create','replace','replace-delta','mkdir','delete','rename','word-count'].includes(operation);
    const dispatch=async action=>{
      try{return await action();}
      catch(error){
        // A transport loss or 5xx after dispatch cannot prove a mutation failed.
        // Do not automatically retry it or report an unconfirmed write as saved.
        if(mutating&&(!(error instanceof FileRequestError)||error.status>=500))error.outcome='unknown';
        throw error;
      }
    };
    if(binary!==null){
      requireThat((binary instanceof Uint8Array&&binary.length<=MAX_FILE)||(binary instanceof Blob&&binary.size<=MAX_FILE),'Invalid binary upload');
      const metadata=new TextEncoder().encode(raw);requireThat(metadata.length<=8192,'Upload metadata too large');
      const prefix=new Uint8Array(4);new DataView(prefix.buffer).setUint32(0,metadata.length,false);
      const body=new Blob([prefix,metadata,binary],{type:'application/octet-stream'});
      return dispatch(()=>this.post(this.base+'/upload',body,{headers:{'Content-Type':'application/octet-stream',Authorization:authorization},timeout:910000}));
    }
    if(binaryResponse)return this.postBinary(this.base+'/use',raw,{Authorization:authorization});
    return dispatch(()=>this.post(this.base+'/use',raw,{headers:{Authorization:authorization},timeout:910000}));
  }
  wordCount(path,previousSHA256){return this.request('word-count',{path,previousSHA256});}
  list(path=''){return this.request('list',{path});}
  mkdir(path){return this.request('mkdir',{path});}
  async supportsInventoryVersions(){
    this.check();const response=await fetch(this.base+'/inventory-versions-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});this.check();if(response.status===404)return false;if(!response.ok)throw new FileRequestError('File inventory capabilities unavailable',response.status);
    const text=await response.text();requireThat(text.length<=1024,'Invalid file inventory capabilities');let value;try{value=JSON.parse(text)}catch{throw Error('Invalid file inventory capabilities')};return !!(value&&Object.keys(value).length===5&&value.version==='codi-file-inventory-versions/1'&&value.maxDirectories===128&&value.maxEntries===2048&&value.maxHashedFiles===64&&value.maxHashBytes===32*1024*1024);
  }
  async inventoryVersions(){
    const result=await this.request('inventory-versions');requireThat(result&&Object.keys(result).length===2&&typeof result.complete==='boolean'&&Array.isArray(result.entries)&&result.entries.length<=2048&&(result.complete||result.entries.length===0),'Invalid file inventory');let hashed=0,bytes=0;
    for(const item of result.entries){requireThat(item&&typeof item.path==='string'&&item.path.length>0&&typeof item.directory==='boolean','Invalid file inventory entry');const keys=Object.keys(item).sort().join(',');if(keys==='directory,path')continue;requireThat(!item.directory&&keys==='bytes,directory,path,sha256'&&Number.isSafeInteger(item.bytes)&&item.bytes>=0&&item.bytes<=MAX_FILE&&typeof item.sha256==='string'&&/^[0-9a-f]{64}$/.test(item.sha256),'Invalid file inventory version');hashed++;bytes+=item.bytes;}
    requireThat(hashed<=64&&bytes<=32*1024*1024,'File inventory version limit exceeded');return result;
  }
  async supportsInventory(){
    this.check();const response=await fetch(this.base+'/inventory-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});this.check();if(response.status===404)return false;if(!response.ok)throw new FileRequestError('File inventory capabilities unavailable',response.status);
    const text=await response.text();requireThat(text.length<=1024,'Invalid file inventory capabilities');let value;try{value=JSON.parse(text)}catch{throw Error('Invalid file inventory capabilities')};return !!(value&&Object.keys(value).length===3&&value.version==='codi-file-inventory/1'&&value.maxDirectories===128&&value.maxEntries===2048);
  }
  async inventory(){const result=await this.request('inventory');requireThat(result&&Object.keys(result).length===2&&typeof result.complete==='boolean'&&Array.isArray(result.entries)&&result.entries.length<=2048&&(!result.complete?result.entries.length===0:true),'Invalid file inventory');for(const item of result.entries)requireThat(item&&Object.keys(item).length===2&&typeof item.path==='string'&&item.path.length>0&&typeof item.directory==='boolean','Invalid file inventory entry');return result;}

  async supportsVersion(){
    this.check();
    const response=await fetch(this.base+'/capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});
    this.check();if(response.status===404)return false;
    if(!response.ok)throw new FileRequestError('File capabilities unavailable',response.status);
    const reader=response.body.getReader(),chunks=[];let length=0;
    try{while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>1024)throw Error('File capabilities response too large');chunks.push(value);}}
    catch(error){await reader.cancel().catch(()=>{});throw error;}
    const raw=new Uint8Array(length);let offset=0;for(const chunk of chunks){raw.set(chunk,offset);offset+=chunk.length;}
    let result;try{result=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}catch{throw Error('Invalid file capabilities');}
    this.check();return !!(result&&Object.keys(result).length===2&&result.version==='codi-file-capabilities/1'&&result.fileVersion===true);
  }
  async version(path){
    const result=await this.request('version',{path});
    requireThat(result&&Object.keys(result).every(key=>['bytes','sha256','acceptedRevision'].includes(key))&&Number.isSafeInteger(result.bytes)&&result.bytes>=0&&result.bytes<=MAX_FILE&&typeof result.sha256==='string'&&/^[0-9a-f]{64}$/.test(result.sha256),'Invalid file version response');
    return result;
  }
  async supportsVersionBatch(){
    this.check();const response=await fetch(this.base+'/version-batch-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});
    this.check();if(response.status===404)return false;
    if(!response.ok)throw new FileRequestError('File version capabilities unavailable',response.status);
    const text=await response.text();requireThat(text.length<=1024,'Invalid file version capabilities');let value;try{value=JSON.parse(text);}catch{throw Error('Invalid file version capabilities');}
    return !!(value&&Object.keys(value).length===2&&value.version==='codi-file-version-batch/1'&&value.maxPaths===16);
  }
  async versions(paths){
    requireThat(Array.isArray(paths)&&paths.length>0&&paths.length<=16&&paths.every(p=>typeof p==='string')&&new Set(paths).size===paths.length,'Invalid file version batch');
    const result=await this.request('versions',{paths});requireThat(result&&Object.keys(result).length===1&&Array.isArray(result.entries)&&result.entries.length===paths.length,'Invalid file version batch response');
    return result.entries.map((entry,i)=>{requireThat(entry&&entry.path===paths[i],'Invalid file version batch path');if(entry.deferred===true){requireThat(Object.keys(entry).length===2,'Invalid deferred file version');return null;}requireThat(Object.keys(entry).length===3&&Number.isSafeInteger(entry.bytes)&&entry.bytes>=0&&entry.bytes<=MAX_FILE&&typeof entry.sha256==='string'&&/^[0-9a-f]{64}$/.test(entry.sha256),'Invalid file version batch item');return {bytes:entry.bytes,sha256:entry.sha256};});
  }
  async readChunked(path,expected,previous,{signal=null}={}){
    const check=()=>{this.check();if(signal?.aborted)throw new DOMException('Cancelled','AbortError')};check();requireThat(previous instanceof Blob&&previous.size<=MAX_FILE&&typeof expected==='string'&&/^[0-9a-f]{64}$/.test(expected),'Invalid chunk read');
    const cap=await fetch(this.base+'/chunk-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});check();if(cap.status===404)return this.read(path);if(!cap.ok)throw new FileRequestError('Chunk capability unavailable',cap.status);
    const capText=await cap.text();check();requireThat(capText.length<=1024,'Invalid chunk capability');let supported;try{supported=JSON.parse(capText)}catch{throw Error('Invalid chunk capability')}requireThat(supported?.version==='codi-file-chunks/1'&&supported.maxBytes===MAX_FILE,'Invalid chunk capability');
    const m=await this.request('chunk-manifest-v1',{path,previousSHA256:expected});check();
    requireThat(m?.version==='codi-file-chunks/1'&&m.sha256===expected&&Number.isSafeInteger(m.size)&&m.size>=0&&m.size<=MAX_FILE&&Array.isArray(m.chunks)&&m.chunks.length<=8193,'Invalid chunk manifest');
    const local=await runFileWorker(this.workerUrl,'chunks',previous,check,signal);check();requireThat(Array.isArray(local)&&local.length<=8193,'Invalid local chunk list');let localOffset=0;const lookup=new Map();for(const c of local){requireThat(Array.isArray(c)&&c.length===3&&c[0]===localOffset&&Number.isSafeInteger(c[1])&&c[1]>0&&c[1]<=262144&&typeof c[2]==='string'&&/^[0-9a-f]{64}$/.test(c[2])&&c[0]+c[1]<=previous.size,'Invalid local chunk');lookup.set(c[2]+':'+c[1],previous.slice(c[0],c[0]+c[1]));localOffset+=c[1]}requireThat(localOffset===previous.size,'Incomplete local chunks');let position=0;const parts=[];
    for(const entry of m.chunks){requireThat(Array.isArray(entry)&&entry.length===3&&entry[0]===position&&Number.isSafeInteger(entry[1])&&entry[1]>0&&entry[1]<=262144&&typeof entry[2]==='string'&&/^[0-9a-f]{64}$/.test(entry[2])&&position+entry[1]<=m.size,'Invalid chunk entry');
      const [offset,length,sha]=entry;let data=lookup.get(sha+':'+length);
      if(!data){const result=await this.request('chunk-read-v1',{path,previousSHA256:expected,offset,length,chunkSHA256:sha});check();requireThat(result?.offset===offset&&result.length===length&&result.sha256===sha&&typeof result.data==='string'&&result.data.length===Math.ceil(length/3)*4,'Invalid chunk response');const bytes=decode(result.data);requireThat(bytes.length===length&&await hexDigest(bytes)===sha,'Chunk integrity check failed');check();data=new Blob([bytes]);}
      parts.push(data);position+=length;
    }
    requireThat(position===m.size,'Incomplete chunk manifest');const blob=new Blob(parts),actual=await runFileWorker(this.workerUrl,'hash',blob,check,signal);check();requireThat(actual===expected,'File integrity check failed');return {data:blob,sha256:actual};
  }
  async read(path){
    this.check();const capability=await fetch(this.base+'/binary-read-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});this.check();
    if(capability.status!==404){
      if(!capability.ok)throw new FileRequestError('File read capabilities unavailable',capability.status);
      const text=await capability.text();requireThat(text.length<=1024,'Invalid binary read capabilities');let value;try{value=JSON.parse(text)}catch{throw Error('Invalid binary read capabilities')}
      if(value&&Object.keys(value).length===2&&value.version==='codi-binary-read/1'&&value.maxBytes===MAX_FILE)return this.request('read-binary',{path},null,true);
    }
    const result=await this.request('read',{path}),data=decode(result.data);
    const actual=[...new Uint8Array(await crypto.subtle.digest('SHA-256',data))].map(b=>b.toString(16).padStart(2,'0')).join('');
    requireThat(result.bytes===data.length&&result.sha256===actual,'File integrity check failed');return {data,sha256:actual,...(result.acceptedRevision ? {acceptedRevision:result.acceptedRevision} : {})};
  }
  async supportsStreamingUpload(){
    this.check();
    const response=await fetch(this.base+'/upload-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});
    this.check();if(response.status===404)return false;
    if(!response.ok)throw new FileRequestError('File upload capabilities unavailable',response.status);
    const body=await response.text();requireThat(body.length<=1024,'Invalid upload capabilities');
    let result;try{result=JSON.parse(body);}catch{throw Error('Invalid upload capabilities');}
    return !!(result&&Object.keys(result).length===2&&result.version==='codi-binary-upload/1'&&result.maxBytes===MAX_FILE);
  }
  async supportsDelta(){
    this.check();const response=await fetch(this.base+'/delta-capabilities',{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});this.check();
    if(response.status===404)return false;if(!response.ok)throw new FileRequestError('File delta capabilities unavailable',response.status);
    const text=await response.text();requireThat(text.length<=1024,'Invalid delta capabilities');let result;try{result=JSON.parse(text)}catch{throw Error('Invalid delta capabilities')}
    return !!(result&&Object.keys(result).length===4&&result.version==='codi-file-delta/1'&&result.block===DELTA_BLOCK&&result.maxBytes===MAX_FILE&&result.maxOps===DELTA_MAX_OPS);
  }
  async write(path,data,previousSHA256=null,{signal=null,previousRevision=null}={}){
    const check=()=>{this.check();if(signal?.aborted)throw new DOMException('Cancelled','AbortError')};check();
    if(typeof data==='string')data=new TextEncoder().encode(data);
    requireThat(data instanceof Uint8Array||(data instanceof Blob&&Object.prototype.toString.call(data)==='[object Blob]'),'File bytes or captured Blob required');
    // Mutable byte arrays are captured synchronously before the first await.
    // Mirror-owned Blobs are already immutable snapshots and can be reused.
    const snapshot=data instanceof Blob?data:new Blob([data]),size=snapshot.size;requireThat(size<=MAX_FILE,'Files are limited to 128 MiB');
    const operation=previousSHA256===null?'create':'replace';let sha256=null;
    if (previousRevision !== null) requireThat(previousSHA256 !== null && typeof previousRevision === 'string' && fileRevision.test(previousRevision),'Invalid previous file revision');
    const condition = previousRevision === null ? {} : {previousRevision};
    const commit = async (op, fields, binary = null) => {
      const receipt = await this.request(op,{...fields,...condition},binary);
      try {
        if (receipt?.representation === 'generated') {
          requireThat(receipt.uploadBytes === size && receipt.uploadSHA256 === sha256,
            'Files did not confirm the uploaded project');
          requireThat(Number.isSafeInteger(receipt.bytes) && receipt.bytes > 0 && receipt.bytes <= MAX_FILE &&
            typeof receipt.sha256 === 'string' && /^[0-9a-f]{64}$/.test(receipt.sha256) &&
            typeof receipt.acceptedRevision === 'string' && fileRevision.test(receipt.acceptedRevision),
            'Files did not confirm the generated project');
          if (previousSHA256 === null) {
            requireThat(receipt.acceptedRevision.endsWith('.1'), 'Files did not confirm the new project revision');
          }
        } else {
          requireThat(receipt?.bytes === size && receipt.sha256 === sha256,'Files did not confirm the uploaded bytes');
        }
        if (previousRevision !== null) {
          const [id, ordinal] = previousRevision.split('.');
          const converted = receipt.representation === 'generated' && receipt.convertedFromOpaque === true;
          const expected = BigInt(ordinal) + (receipt.sha256 === previousSHA256 && !converted ? 0n : 1n);
          requireThat(receipt.acceptedRevision === id+'.'+expected,'Files did not confirm the accepted revision');
        }
        return receipt;
      } catch (error) { error.outcome='unknown'; throw error; }
    };
    if(previousSHA256!==null&&size>=2*DELTA_BLOCK&&await this.supportsDelta()){
      const signatures=await this.request('delta-signatures',{path,previousSHA256});check();
      requireThat(signatures?.sha256===previousSHA256,'Delta base version changed');
      const result=await runFileWorker(this.workerUrl,'delta',snapshot,check,signal,{signature:signatures});check();
      requireThat(result&&typeof result.sha256==='string'&&/^[0-9a-f]{64}$/.test(result.sha256)&&(result.patch===null||(result.patch instanceof Blob&&result.patch.size<size&&typeof result.patchSHA256==='string'&&/^[0-9a-f]{64}$/.test(result.patchSHA256))),'Invalid delta worker result');
      sha256=result.sha256;
      if(result.patch!==null)return commit('replace-delta',{path,format:'codi-file-delta/1',size:size,sha256,previousSHA256,patchSize:result.patch.size,patchSHA256:result.patchSHA256},result.patch);
    }
    if(await this.supportsStreamingUpload()){
      if(sha256===null)sha256=await runFileWorker(this.workerUrl,'hash',snapshot,check,signal);check();requireThat(typeof sha256==='string'&&/^[0-9a-f]{64}$/.test(sha256),'Invalid file digest');
      return commit(operation,{path,format:'codi-binary-upload/1',size:size,sha256,...(previousSHA256===null?{}:{previousSHA256})},snapshot);
    }
    // Legacy JSON fallback still encodes on the main thread; not release-ready
    // for the all-heavy-processing-off-thread goal.
    const legacy=new Uint8Array(await snapshot.arrayBuffer());check();sha256=await hexDigest(legacy);check();return commit(operation,{path,data:encode(legacy),...(previousSHA256===null?{}:{previousSHA256})});
  }
  remove(path,previousSHA256=null,{previousRevision}={}){return this.request('delete',{path,previousSHA256,previousRevision});}
  rename(path,destination,previousSHA256,{previousRevision}={}){return this.request('rename',{path,destination,previousSHA256,previousRevision});}
}
