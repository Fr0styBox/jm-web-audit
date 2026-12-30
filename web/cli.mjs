#!/usr/bin/env node
// Offline static HTML audit for CI and local development.
import { open } from 'node:fs/promises';
import { TextDecoder } from 'node:util';
import { audit, MAX_SOURCE } from './dist/audit.mjs';

const USAGE = 'Usage: node web/cli.mjs <file.html> [--min-score 0..100] [--json]\n       node web/cli.mjs --help\n\nOffline checks only. Exit codes: 0 success, 1 below threshold, 2 input error.';
const BYTE_LIMIT = MAX_SOURCE * 4;
function options(args) {
  let file, minScore, json = false, positional = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!positional && arg === '--') { positional = true; continue; }
    if (!positional && arg === '--json') {
      if (json) throw new Error('--json was supplied twice.');
      json = true; continue;
    }
    if (!positional && arg === '--min-score') {
      const value = args[++i];
      if (minScore !== undefined || !/^(?:0|[1-9][0-9]?|100)$/.test(value ?? '')) {
        throw new Error('--min-score requires one integer from 0 to 100.');
      }
      minScore = Number(value); continue;
    }
    if (!positional && arg.startsWith('-')) throw new Error('Unknown option. Use --help.');
    if (file !== undefined) throw new Error('Provide exactly one HTML file.');
    file = arg;
  }
  if (!file) throw new Error('Provide exactly one HTML file.');
  return { file, minScore, json };
}

async function readSource(path) {
  // lstat before opening to avoid blocking on a FIFO or device.
  const { stat } = await import('node:fs/promises');
  const info = await stat(path);
  if (!info.isFile()) throw new Error('Input must be a regular file.');
  if (info.size > BYTE_LIMIT) throw new Error('File exceeds the 4 MB byte limit.');
  // O_NONBLOCK also protects against a FIFO replacing the path between stat and open.
  const { constants } = await import('node:fs');
  const handle = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const current = await handle.stat();
    if (!current.isFile()) throw new Error('Input must be a regular file.');
    if (current.size > BYTE_LIMIT) throw new Error('File exceeds the 4 MB byte limit.');
    const bytes = Buffer.alloc(BYTE_LIMIT + 1);
    let total = 0;
    while (total < bytes.length) {
      const { bytesRead } = await handle.read(bytes, total, bytes.length - total, null);
      if (!bytesRead) break;
      total += bytesRead;
    }
    if (total > BYTE_LIMIT) throw new Error('File exceeds the 4 MB byte limit.');
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, total));
  } finally {
    await handle.close();
  }
}

const safeText = value => String(value).replace(/[\x00-\x1f\x7f-\x9f]/g, ' ');
async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
    console.log(USAGE); return 0;
  }
  const opt = options(args);
  const result = audit(await readSource(opt.file));
  const failed = opt.minScore !== undefined && result.score < opt.minScore;
  if (opt.json) {
    // Machine-readable output only; the audit report schema matches the browser.
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('JM Web Audit — offline HTML source');
    console.log('Score: ' + result.score + '/100 (heuristic)');
    console.log(result.checks.length + ' checks; ' + result.summary.review + ' need review');
    for (const check of result.checks) {
      console.log('[' + check.status.toUpperCase() + '] ' + safeText(check.title) + ': ' + safeText(check.detail));
    }
    console.log(result.limitations);
  }
  if (failed) console.error('Score ' + result.score + ' is below minimum ' + opt.minScore + '.');
  return failed ? 1 : 0;
}
try {
  process.exitCode = await main();
} catch (error) {
  console.error('Error: ' + safeText(error?.message ?? 'Unknown error'));
  process.exitCode = 2;
}
