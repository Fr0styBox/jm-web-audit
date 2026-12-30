import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { audit } from '../dist/audit.mjs';
const cli = fileURLToPath(new URL('../cli.mjs', import.meta.url));
const run = (...args) => spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:5000});
function fixture(t, content) {
  const dir = mkdtempSync(join(tmpdir(),'jm-audit-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,'page.html');writeFileSync(file,content);
  return {dir,file};
}
const html='<!doctype html><html lang="en"><title>Example</title><h1>Hi</h1><img src="x">';
test('CLI help explains exit codes',()=>{const r=run('--help');assert.equal(r.status,0);assert.match(r.stdout,/Exit codes/)});
test('JSON output equals browser engine',t=>{const {file}=fixture(t,html);const r=run(file,'--json');assert.equal(r.status,0,r.stderr);assert.deepEqual(JSON.parse(r.stdout),audit(html));assert.equal(r.stderr,'')});
test('threshold at boundary passes',t=>{const {file}=fixture(t,html);assert.equal(run(file,'--min-score',String(audit(html).score)).status,0)});
test('threshold failure retains JSON on stdout',t=>{const {file}=fixture(t,html);const r=run(file,'--min-score','100','--json');assert.equal(r.status,1);assert.equal(JSON.parse(r.stdout).score,audit(html).score);assert.match(r.stderr,/below minimum/)});
test('zero threshold accepts any numeric score',t=>{const {file}=fixture(t,'<p>Test</p>');assert.equal(run(file,'--min-score','0').status,0)});
test('bad arguments fail without auditing',t=>{const {file}=fixture(t,html);for(const args of [[],[file,'--min-score','-1'],[file,'--min-score','101'],[file,'--min-score','1.5'],[file,'--min-score'],[file,'--foo'],[file,file],[file,'--json','--json']]){const r=run(...args);assert.equal(r.status,2,r.stdout+r.stderr);assert.equal(r.stdout,'')}});
test('missing and non-regular files fail',t=>{const {dir}=fixture(t,html);const sub=join(dir,'folder');mkdirSync(sub);assert.equal(run(join(dir,'missing.html')).status,2);assert.equal(run(sub).status,2)});
test('invalid UTF-8 and empty input fail',t=>{const {file}=fixture(t,Buffer.from([0xff]));assert.equal(run(file).status,2);writeFileSync(file,'   ');assert.equal(run(file).status,2)});
test('size limits reject bytes and decoded characters',t=>{const {file}=fixture(t,'x'.repeat(4_000_001));assert.equal(run(file).status,2);writeFileSync(file,'x'.repeat(1_000_001));assert.equal(run(file).status,2)});
test('text output cannot inject terminal control escape',t=>{const {file}=fixture(t,'<title>\x1b[31mHi</title>');const r=run(file);assert.equal(r.status,0);assert.ok(!r.stdout.includes('\x1b'))});
