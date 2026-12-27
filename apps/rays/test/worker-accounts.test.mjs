import test from 'node:test';
import assert from 'node:assert/strict';
import {build} from 'esbuild';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs/promises';
const file=new URL('../node_modules/.cache/rays-worker-accounts-test.mjs',import.meta.url);
await fs.mkdir(new URL('.',file),{recursive:true});
await build({entryPoints:['src/ui/worker-accounts.ts'],bundle:true,outfile:fileURLToPath(file),format:'esm',platform:'node'});
const {resetCountdown,dailyUsage,combinedUsage}=await import(file.href);
const account={used_today:123,remaining_today:99877,daily_limit:100000,usage_day:86400,usage_state:'ok',usage_updated_at:86410};
test('unknown usage never becomes zero or a full available budget',()=>{assert.deepEqual(dailyUsage({...account,used_today:null,remaining_today:null},86430),{used:null,remaining:null,fraction:null,stale:true});});
test('UTC rollover hides yesterday counters until provider refresh',()=>{const result=dailyUsage(account,172800);assert.equal(result.used,null);assert.equal(result.remaining,null);assert.equal(result.stale,true);});
test('provider permission failures preserve clearly stale last-known usage',()=>{const result=dailyUsage({...account,usage_state:'permission_required'},86430);assert.equal(result.used,123);assert.equal(result.stale,true);});
test('countdowns stay nonnegative and accurately cross UTC reset',()=>{assert.equal(resetCountdown(86400,86399),'00:00:01');assert.equal(resetCountdown(172800,86400),'24:00:00');assert.equal(resetCountdown(1,2),'00:00:00');});
test('paid plans have no daily percentage',()=>{assert.equal(dailyUsage({...account,daily_limit:null},86430).fraction,null);});

test('combined totals sum independent account budgets and usage',()=>{const result=combinedUsage([account,{...account,used_today:200,remaining_today:99800}],86430);assert.equal(result.used,323);assert.equal(result.remaining,199677);assert.equal(result.allowance,200000);assert.equal(result.known,2);});
test('combined totals disclose incomplete data instead of assuming unused quota',()=>{const result=combinedUsage([account,{...account,used_today:null,remaining_today:null}],86430);assert.equal(result.used,123);assert.equal(result.remaining,null);assert.equal(result.known,1);assert.equal(result.total,2);});
test('paid accounts do not create a fabricated aggregate daily cap',()=>{const result=combinedUsage([account,{...account,daily_limit:null,remaining_today:null}],86430);assert.equal(result.allowance,null);assert.equal(result.remaining,null);assert.equal(result.uncapped,true);});
