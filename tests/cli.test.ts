import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawn, spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {baseEnv, getFreePort, httpRequest, makeTempDir, PROJECT_ROOT, rmDir, waitFor} from './helpers.ts';

test('isolated CLI lifecycle and credential hygiene', {timeout:30000}, async t => {
  const tmp=makeTempDir('cli');
  t.after(()=>rmDir(tmp));
  const cwd=tmp+'/connector';
  fs.mkdirSync(cwd);
  for(const item of ['src','scripts','package.json']) fs.cpSync(PROJECT_ROOT+'/'+item,cwd+'/'+item,{recursive:true});
  fs.symlinkSync(PROJECT_ROOT+'/node_modules',cwd+'/node_modules');
  const port=await getFreePort();
  fs.mkdirSync(tmp+'/workspace');
  const env=baseEnv(tmp+'/workspace',{port,tokenFile:tmp+'/state/tokens.json',backupDir:tmp+'/backup'});
  function cli(script:string,...args:string[]) {
    const r=spawnSync(process.execPath,['scripts/'+script+'.ts',...args],{env,cwd,encoding:'utf8',timeout:6000});
    assert.equal(r.status,0);
    assert.ok(!r.stderr.includes('wsmcp_'));
    return r.stdout.trim();
  }
  const first=cli('token-generate','--name','trial');
  assert.ok(first.startsWith('wsmcp_'));
  const second=cli('token-rotate','--name','trial');
  assert.ok(second.startsWith('wsmcp_') && second!==first);
  assert.ok(!cli('token-list').includes(second));
  assert.equal(JSON.parse(cli('doctor','--json')).ok,true);
  const child=spawn(process.execPath,['src/server.ts'],{cwd,env});
  t.after(()=>{if(child.exitCode===null) child.kill()});
  let log='';
  child.stderr.on('data',chunk=>{log+=chunk});
  for(let i=0;i<100 && !log.includes('claude_connect_started');i++) await waitFor(50);
  assert.ok(log.includes('claude_connect_started'));
  const request=async (token:string)=> (await httpRequest(port,{method:'POST',path:'/mcp',
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json, text/event-stream'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'fixture',version:'1'}}})}));
  assert.equal((await request(first)).status,401);
  const handshake=await request(second);
  assert.equal(handshake.status,200);
  assert.match(handshake.body,/serverInfo/);
  cli('token-revoke','--name','trial');
  assert.equal((await request(second)).status,401);
  const exited=once(child,'exit');
  child.kill('SIGTERM');
  assert.equal((await exited)[0],0);
  assert.ok(!log.includes(first) && !log.includes(second));
  assert.match(cli('recover','list'),/No recovery/);
});
