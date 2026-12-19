import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { startTestServer, callTool, httpRequest } from './helpers.ts';

const hash = (value: string) => createHash('sha256').update(value).digest('hex');
const path = 'src/sample.ts';
const files = { [path]: 'export const x = 1;\n', '.env': 'PRIVATE_FIXTURE' };
const scopes = ['read','review','edit'] as const;

test('stateless HTTP admission, throttling and health', async t => {
  const s = await startTestServer({envOverrides:{WORKSPACE_MCP_MAX_BODY_BYTES:'1024',WORKSPACE_MCP_AUTH_FAIL_LIMIT:'2'}});
  t.after(() => s.cleanup());
  const port = s.running.port;
  assert.deepEqual((await httpRequest(port,{path:'/health'})).json,{status:'ok'});
  const request = async (headers:Record<string,string>, body='{}') =>
    (await httpRequest(port,{path:'/mcp',method:'POST',headers,body})).status;
  const auth = {Authorization:'Bearer '+s.token,'Content-Type':'application/json'};
  assert.equal(await request({...auth,Host:'invalid.example'}),403);
  assert.equal(await request({...auth,Origin:'https://untrusted.invalid'}),403);
  assert.equal(await request(auth,'x'.repeat(1025)),413);
  assert.equal(await request({}),401);
  assert.equal(await request({Authorization:'Bearer invalid'}),401);
  assert.equal(await request({}),429);
});

test('SDK discovery, reads, preview, concurrent edits, stale rejection and revocation',async t=>{
  const s = await startTestServer({mode:'edit', scopes:[...scopes], files});
  t.after(() => s.cleanup());
  const {client} = await s.connectClient();
  t.after(() => client.close());
  const names = (await client.listTools()).tools.map(tool=>tool.name);
  assert.equal((await callTool(client, 'workspace_info')).json.service, 'claude-connect');
  for(const name of ['workspace_info','read_file','create_file','replace_text']) assert.ok(names.includes(name));
  for (const [name,args] of [['workspace_info',{}],['list_directory',{path:'src'}],['read_file',{path}]] as const) {
    const result = await callTool(client,name,args);
    assert.equal(result.isError,false,result.text);
  }
  const denied = await callTool(client,'read_file',{path:'.env'});
  assert.equal(denied.isError,true);
  assert.doesNotMatch(denied.text,/PRIVATE_FIXTURE/);
  const created = await callTool(client,'create_file',{path:'src/new.ts',content:'export {};\n'});
  assert.equal(created.isError,false,created.text);
  const edit = {path,old_text:'1',new_text:'2'};
  const preview = await callTool(client,'preview_diff',edit);
  assert.equal(preview.isError,false,preview.text);
  const disk = () => readFileSync(join(s.root,path),'utf8');
  assert.equal(disk(),files[path]);
  const apply = () => callTool(client,'replace_text',{...edit,expected_sha256:hash(files[path])});
  const results = await Promise.all([apply(),apply()]);
  assert.equal(results.filter(r=>r.isError).length,1);
  assert.equal(disk(),'export const x = 2;\n');
  assert.ok((await callTool(client,'get_file_hash',{path})).text.includes(hash(disk())));
  assert.equal((await apply()).isError,true);
  s.tokenStore.revoke({id:s.tokenId});
  const response = await httpRequest(s.running.port,{path:'/mcp',method:'POST',headers:{Authorization:'Bearer '+s.token}});
  assert.equal(response.status,401);
});

for(const mode of ['read-only','review','edit'] as const) {
  test(mode+' cannot write without both grants', async t=>{
    const s = await startTestServer({mode,files,scopes:mode==='edit'?['read']:[...scopes]});
    t.after(()=>s.cleanup());
    const {client}=await s.connectClient();
    t.after(()=>client.close());
    const target='src/denied.ts';
    const result=await callTool(client,'create_file',{path:target,content:'export {};'});
    assert.equal(result.isError,true);
    assert.equal(existsSync(join(s.root,target)),false);
  });
}

test('SDK discovers the complete catalog and respects review restrictions',async t=>{
  const {ALL_TOOL_NAMES}=await import('../src/tools/register.ts');
  const s=await startTestServer({mode:'review',scopes:[...scopes],files});
  t.after(()=>s.cleanup());
  const {client}=await s.connectClient();
  t.after(()=>client.close());
  assert.deepEqual((await client.listTools()).tools.map(x=>x.name).sort(),[...ALL_TOOL_NAMES].sort());
  for(const [name,args] of [
    ['workspace_summary',{}],['file_tree',{}],['file_info',{path}],
    ['read_multiple_files',{paths:[path]}],['search_files',{pattern:'*.ts'}],
    ['search_text',{query:'const'}],['validate_changes',{paths:[path]}],
    ['preview_diff',{path,new_content:'example'}],['file_outline',{path}],['project_map',{}]
  ] as const){
    const r=await callTool(client,name,args);
    assert.equal(r.isError,false,name+' '+r.text);
  }
  assert.equal(readFileSync(join(s.root,path),'utf8'),files[path]);
});
