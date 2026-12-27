import test from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs/promises';
// Keep React external so the component and renderer share one hook dispatcher.
const filename = new URL('../node_modules/.cache/rays-user-editor-test.mjs', import.meta.url);
await fs.mkdir(new URL('.', filename), {recursive:true});
await build({entryPoints:['src/ui/UserEditor.tsx'],bundle:true,outfile:fileURLToPath(filename),format:'esm',platform:'node',jsx:'automatic',packages:'external'});
const {default:UserEditor} = await import(filename.href);
const user = {id:'test',name:'Example',quota_bytes:107374182400,quota_unlimited:false,duration_seconds:2592000,expires_at:null,max_devices:5};
const render = value => renderToStaticMarkup(createElement(UserEditor, {user:value,lang:'en',onClose(){},onSave:async()=>{}}));
test('new user exposes finite traffic and time inputs',()=>{const html=render(null);assert.match(html,/Traffic quota \(GB\)/);assert.match(html,/Valid for \(days\)/);assert.match(html,/Maximum devices/)});
test('unlimited traffic and time hide both finite inputs when editing',()=>{const html=render({...user,quota_unlimited:true,duration_seconds:null});assert.doesNotMatch(html,/Traffic quota \(GB\)/);assert.doesNotMatch(html,/Valid for \(days\)/);assert.match(html,/Unlimited time/);assert.match(html,/Save changes/)});
test('fixed-expiry users retain an editable deadline instead of acquiring a duration',()=>{const html=render({...user,duration_seconds:null,expires_at:1800000000});assert.match(html,/datetime-local/);assert.doesNotMatch(html,/Valid for \(days\)/)});
test('time and traffic limits are independent',()=>{const html=render({...user,quota_unlimited:true});assert.doesNotMatch(html,/Traffic quota \(GB\)/);assert.match(html,/Valid for \(days\)/)});
