import test from 'node:test';
import assert from 'node:assert/strict';
import {build} from 'esbuild';
import {fileURLToPath} from 'node:url';
const file=new URL('../node_modules/.cache/rays-user-usage-test.mjs',import.meta.url);
await build({entryPoints:['src/ui/user-usage.ts'],bundle:true,outfile:fileURLToPath(file),format:'esm',platform:'node'});
const {mergeUserUsage,selectedUsage}=await import(file.href);
test('usage joins by user ID and preserves lifetime quota for editing',()=>{
 const rows=mergeUserUsage([{id:'b',used_bytes:500},{id:'a',used_bytes:200}],[{user_id:'a',day_bytes:5,month_bytes:20,tracking_since:123},{user_id:'b',day_bytes:8,month_bytes:40,tracking_since:123}]);
 assert.equal(selectedUsage(rows[0],'total'),500);assert.equal(selectedUsage(rows[0],'day'),8);assert.equal(selectedUsage(rows[0],'month'),40);assert.equal(rows[1].used_bytes,200);
});
test('older servers and missing rows show unknown instead of false zero',()=>{
 const [row]=mergeUserUsage([{id:'a',used_bytes:200}],[{user_id:'a',used_bytes:200}]);
 assert.equal(selectedUsage(row,'day'),null);assert.equal(selectedUsage(row,'total'),200);
});
test('zero traffic stays zero and invalid counters stay unknown',()=>{
 assert.equal(selectedUsage({day_bytes:0},'day'),0);assert.equal(selectedUsage({day_bytes:-1},'day'),null);assert.equal(selectedUsage({day_bytes:NaN},'day'),null);
});
