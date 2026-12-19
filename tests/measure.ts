import {callTool, startTestServer, waitFor} from './helpers.ts';
const path='src/example.ts';
const files:Record<string,string>={[path]:'export const flag = 0;\n'.repeat(3000)};
for(let i=0;i<200;i++) files['src/a/b/c/'+i+'.ts']='export const sample = 1;\n';
const s=await startTestServer({mode:'edit',scopes:['read','review','edit'],files});
try {
  const {client}=await s.connectClient();
  const elapsed=(start:number)=>+(performance.now()-start).toFixed(2);
  const cpu=(start:NodeJS.CpuUsage)=>{const d=process.cpuUsage(start);return (d.system+d.user)/1000};
  const idle=process.cpuUsage();
  await waitFor(1000);
  console.log('idle ms CPU in 1s',cpu(idle));
  async function measure(name:string,args:Record<string,unknown>,n=1) {
    const start=performance.now(), usage=process.cpuUsage();
    let bytes=0;
    for(let i=0;i<n;i++){
      const r=await callTool(client,name,args);
      if(r.isError) throw Error(name+' failed');
      bytes+=Buffer.byteLength(JSON.stringify(r.raw));
    }
    console.log({name,n,bytes,elapsedMs:elapsed(start),cpuMs:cpu(usage)});
  }
  await measure('read_file',{path,max_bytes:100000});
  await measure('read_lines',{path,start_line:10,end_line:19});
  await measure('search_text',{query:'absent'},3);
  await measure('batch_edit',{edits:['alpha','beta'].map(p=>({operation:'create',path:p+'.txt',content:'sample'}))});
  console.log('maxRSS KiB',process.resourceUsage().maxRSS);
  await client.close();
} finally {await s.cleanup()}
