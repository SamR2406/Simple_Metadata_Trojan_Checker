#!/usr/bin/env node
import { stat, readdir } from 'node:fs/promises';
import path from 'node:path';
import { scanFile } from './scanner.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const targets = args.filter((arg) => arg !== '--json' && arg !== '--help' && arg !== '-h');

if (args.includes('--help') || args.includes('-h') || targets.length === 0) {
  console.log(`Usage: meta-horse <file-or-directory> [more paths] [--json]

Examples:
  npm run scan -- ./sample.pdf
  npm run scan -- ./documents --json`);
  process.exit(args.includes('--help') || args.includes('-h') ? 0 : 1);
}

const files = [];
for (const target of targets) {
  await collectFiles(path.resolve(target), files);
}

const results = [];
for (const file of files) {
  results.push(await scanFile(file));
}

if (json) {
  console.log(JSON.stringify(results, null, 2));
} else {
  for (const result of results) {
    printResult(result);
  }
}

async function collectFiles(target, files) {
  const info = await stat(target);
  if (info.isDirectory()) {
    const entries = await readdir(target, { withFileTypes: true });
    for (const entry of entries) {
      await collectFiles(path.join(target, entry.name), files);
    }
    return;
  }

  if (info.isFile()) {
    files.push(target);
  }
}

function printResult(result) {
  const label = result.risk.toUpperCase().padEnd(8);
  console.log(`${label} ${result.file}`);
  console.log(`  type: ${result.type}`);
  console.log(`  score: ${result.score}`);

  if (Object.keys(result.metadata).length > 0) {
    console.log('  metadata:');
    for (const [key, value] of Object.entries(result.metadata)) {
      console.log(`    ${key}: ${value}`);
    }
  }

  if (result.findings.length === 0) {
    console.log('  findings: none');
  } else {
    console.log('  findings:');
    for (const finding of result.findings) {
      console.log(`    [${finding.severity}] ${finding.name}: ${finding.detail}`);
    }
  }

  if (result.errors.length > 0) {
    console.log('  errors:');
    for (const error of result.errors) {
      console.log(`    ${error}`);
    }
  }

  console.log('');
}
