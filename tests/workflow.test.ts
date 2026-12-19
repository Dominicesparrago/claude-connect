import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { callTool, startTestServer, makeConfig } from './helpers.ts';
import { parseUnifiedPatch } from '../src/utilities/patch.ts';
import { validateSearchRegex } from '../src/filesystem/search.ts';
const hash = (text:string) => createHash('sha256').update(text).digest('hex');

test('reject unsafe configuration, excessive expressions and malformed hunks', () => {
  assert.throws(() => makeConfig(import.meta.dirname), /disjoint/);
  assert.throws(() => validateSearchRegex('(a|aa)+$'));
  assert.throws(() => parseUnifiedPatch('--- a/x\n+++ b/x\n@@ -1,8 +1 @@\n-old\n+new\n'));
});

test('SDK review, batch preflight, patch and coworker conflict', async t => {
  const path = 'src/a.txt';
  const initial = 'first\r\nsecond\r\n';
  const s = await startTestServer({
    mode:'edit', scopes:['read','review','edit'], allowedDirectories:'src',
    files:{[path]:initial,'src/b.txt':'B\n','src/settings.ts':'const password = "synthetic-value";','outside.txt':'outside'}
  });
  t.after(()=>s.cleanup());
  const {client} = await s.connectClient();
  t.after(()=>client.close());
  const disk = ()=>readFileSync(s.root+'/'+path,'utf8');
  const call = (name:string,args:Record<string,unknown>) => callTool(client,name,args);
  for (const name of ['read_file','get_file_hash','file_info']) {
    assert.ok((await call(name,{path:'outside.txt'})).isError);
  }
  const cached = await call('read_file',{path,if_none_match:hash(initial)});
  assert.equal(cached.json.unchanged,true);
  assert.equal(cached.json.content,undefined);
  const blocked = await call('preview_diff',{path:'src/settings.ts',new_content:'safe'});
  assert.ok(blocked.isError);
  assert.doesNotMatch(blocked.text,/synthetic-value/);
  const preview = await call('preview_diff',{path,new_content:'final\n'});
  assert.equal(preview.json.sha256_after,hash('final\r\n'));
  const edits = [{operation:'write',path,content:'final\n',expected_sha256:hash(initial)},
    {operation:'replace',path:'src/b.txt',old_text:'B',new_text:'C',expected_sha256:hash('stale')}];
  assert.ok((await call('batch_edit',{edits})).isError);
  assert.equal(disk(),initial);
  edits[1]!.expected_sha256=hash('B\n');
  const batch = await call('batch_edit',{edits});
  assert.equal(batch.isError,false,batch.text);
  assert.equal(hash(disk()),preview.json.sha256_after);
  assert.equal(readFileSync(s.root+'/src/b.txt','utf8'),'C\n');
  const patch = await call('apply_patch',{path,expected_sha256:hash(disk()),patch:'--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1 +1 @@\n-final\n+patched\n'});
  assert.equal(patch.isError,false,patch.text);
  assert.equal(disk(),'patched\r\n');
  const expected_sha256=hash(disk());
  writeFileSync(s.root+'/'+path,'manual');
  assert.ok((await call('write_file',{path,expected_sha256,content:'lost'})).isError);
  assert.equal(disk(),'manual');
});

test('insufficient backup quota denies the entire write before publication', async t => {
  const path = 'sample.txt';
  const s = await startTestServer({mode:'edit',scopes:['read','edit'],files:{[path]:'original'},
    envOverrides:{WORKSPACE_MCP_BACKUP_MAX_BYTES:'1024'}});
  t.after(()=>s.cleanup());
  const {client}=await s.connectClient();
  t.after(()=>client.close());
  const result=await callTool(client,'write_file',{path,expected_sha256:hash('original'),content:'replacement'});
  assert.equal(result.json.error.code,'BACKUP_STORAGE_LIMIT');
  assert.equal(readFileSync(s.root+'/'+path,'utf8'),'original');
});
