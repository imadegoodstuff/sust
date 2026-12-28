'use strict';

// The test server inherits this preload. Only its compiler children are
// intercepted, so the real execFile, argv, cwd and temp-file path are tested
// even on Windows, without registering a shell wrapper or compiling a binary.
const fs = require('node:fs');
const path = require('node:path');
const command = path.basename(process.argv[1]);
if (command === 'audit' || command === 'fmt') {
  const source = process.argv[2];
  if (source !== path.join(process.cwd(), 'document.sust')) process.exit(2);
  const text = fs.readFileSync(source, 'utf8');
  if (text.includes('BROKEN')) {
    console.error(`${source}:2:9: error: expected bool`);
    process.exit(1);
  }
  if (command === 'fmt') {
    fs.writeSync(1, text.replace('vault  ', 'vault ').replace(/\r\n/g, '\n'));
    process.exit(0);
  }
  const report = {
    diagnostics: [
      { code: 'S01', severity: 'warning', line: 2, column: 3, message: 'Review pay', suggestion: 'Add a check.' },
      { code: 'S02', severity: 'info', line: 1, column: 1, message: 'Note: 支付' }
    ],
    functions: [{ name: 'pay', estimatedCu: 1234 }]
  };
  fs.writeSync(1, JSON.stringify(report));
  process.exit(0);
}
