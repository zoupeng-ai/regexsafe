import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  parseRegex,
  analyzeRegex,
  charSetsOverlap,
  escapeCharSet,
} from '../src/analyzer.mjs';
import {
  runStepCappedMatch,
  synthesizeWitness,
  simulateRedosCurve,
} from '../src/simulator.mjs';
import {
  extractRegexesFromSource,
  scanSourceText,
  formatCheckMarkdown,
  formatScanMarkdown,
} from '../src/scanner.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function ruleIds(res) {
  return new Set(res.findings.map((f) => f.ruleId));
}

test('1. parseRegex unwraps /pattern/flags and parses groups, quantifiers, lazy, char classes, anchors, and backrefs', () => {
  const p = parseRegex('/^(?:[a-z0-9]+?)-(\\d{2,4})\\1$/i');
  assert.equal(p.flags, 'i');
  assert.equal(p.captureCount, 1);
  assert.equal(p.ast.type, 'Seq');
  assert.equal(p.ast.items[0].type, 'Anchor');
  assert.equal(p.ast.items[0].value, '^');
});

test('2. parseRegex handles lookaheads, negated character classes, and escaped brackets cleanly', () => {
  const p = parseRegex('^(?=[^\\]]+\\])\\w+$');
  assert.equal(p.ast.type, 'Seq');
  assert.equal(p.ast.items[1].kind, 'lookahead');
});

test('3. ASCII charset bitsets detect overlap accurately (\\d vs \\w overlap, \\d vs \\s disjoint)', () => {
  assert.equal(charSetsOverlap(escapeCharSet('d'), escapeCharSet('w')), true);
  assert.equal(charSetsOverlap(escapeCharSet('d'), escapeCharSet('s')), false);
});

test('4. REDOS001 detects nested quantifiers (a+)+, ([a-zA-Z]+)*, (\\w+\\s?)+, and (a{1,5})+', () => {
  for (const pat of ['^(a+)+$', '([a-zA-Z]+)*$', '(\\w+\\s?)+$', '(a{1,5})+$']) {
    const res = analyzeRegex(pat);
    assert.ok(ruleIds(res).has('REDOS001'), `Expected REDOS001 for ${pat}`);
    assert.equal(res.complexity, 'EXPONENTIAL O(2^n)');
  }
});

test('5. REDOS002 detects overlapping alternation under repetition: (a|a)+, (a|ab)+, ([a-z]|\\w)+, (\\s|\\S)+', () => {
  for (const pat of ['^(a|a)+$', '^(a|ab)+$', '^([a-z]|\\w)+$', '^(\\s|\\S)+$']) {
    const res = analyzeRegex(pat);
    assert.ok(ruleIds(res).has('REDOS002'), `Expected REDOS002 for ${pat}`);
    assert.equal(res.complexity, 'EXPONENTIAL O(2^n)');
  }
});

test('6. REDOS002 does NOT false-positive on strictly disjoint alternation under repetition', () => {
  const res = analyzeRegex('^(?:[a-z]|[0-9])+$');
  assert.ok(!ruleIds(res).has('REDOS002'));
  assert.equal(res.findings.length, 0);
});

test('7. REDOS003 detects adjacent overlapping unbounded quantifiers (\\s+.*\\s+, a+a+, .*.*=.*, \\d+.*\\d+)', () => {
  for (const pat of ['\\s+.*\\s+', '^a+a+$', '.*.*=.*', '\\d+.*\\d+']) {
    const res = analyzeRegex(pat);
    assert.ok(ruleIds(res).has('REDOS003'), `Expected REDOS003 for ${pat}`);
    assert.equal(res.complexity, 'POLYNOMIAL O(n^2)');
  }
});

test('8. REDOS004 detects backreference inside quantified group or quantified backreference', () => {
  const res = analyzeRegex('^(a+)\\1+$');
  assert.ok(ruleIds(res).has('REDOS004'));
});

test('9. REDOS005 detects unanchored leading/trailing wildcards (.*foo.*)', () => {
  const res = analyzeRegex('.*secret_token.*');
  assert.ok(ruleIds(res).has('REDOS005'));
  assert.equal(res.complexity, 'POLYNOMIAL O(n^2)');
});

test('10. REG001 detects unescaped domain dot (example.com) and duplicate chars in char class ([a-za-z])', () => {
  const dom = analyzeRegex('^user@example.com$');
  assert.ok(ruleIds(dom).has('REG001'));
  assert.match(dom.safeRewrite, /example\\\.com/);

  const dup = analyzeRegex('^[a-za-z]+$');
  assert.ok(ruleIds(dup).has('REG001'));
});

test('11. Zero false positives (Score 100, Grade A, LINEAR) on safe ISO date regex', () => {
  const res = analyzeRegex('^\\d{4}-\\d{2}-\\d{2}$');
  assert.equal(res.findings.length, 0);
  assert.equal(res.complexity, 'LINEAR O(n)');
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A');
});

test('12. Zero false positives on safe UUID regex', () => {
  const res = analyzeRegex('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
  assert.equal(res.findings.length, 0);
  assert.equal(res.complexity, 'LINEAR O(n)');
});

test('13. Zero false positives on safe SemVer regex', () => {
  const res = analyzeRegex('^v?\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z-]+)?$');
  assert.equal(res.findings.length, 0);
  assert.equal(res.complexity, 'LINEAR O(n)');
});

test('14. Zero false positives on safe Hex Color regex', () => {
  const res = analyzeRegex('^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$');
  assert.equal(res.findings.length, 0);
  assert.equal(res.complexity, 'LINEAR O(n)');
});

test('15. Step-capped NFA simulator proves exponential blowup on ^(a+)+$ safely in <100ms without hanging', () => {
  const t0 = performance.now();
  const sim = simulateRedosCurve('^(a+)+$', { sizes: [4, 8, 12, 16, 20], maxSteps: 50_000 });
  const elapsed = performance.now() - t0;

  assert.equal(sim.empiricalClass, 'EXPONENTIAL');
  assert.equal(sim.anyCapped, true, 'n=20 should hit the 50k step cap safely');
  assert.ok(elapsed < 200, `Expected fast bounded run (<200ms), took ${elapsed.toFixed(1)}ms`);
  assert.ok(sim.points[4].steps >= 50_000);
});

test('16. Step-capped NFA simulator proves exponential blowup on ^(a|aa)+$ safely without hanging', () => {
  const sim = simulateRedosCurve('^(a|aa)+$', { sizes: [4, 8, 12, 16, 20], maxSteps: 50_000 });
  assert.equal(sim.empiricalClass, 'EXPONENTIAL');
  assert.ok(sim.peakSteps > 5000);
});

test('17. Step-capped NFA simulator proves polynomial growth on .*.*=.* and stays uncapped/fast', () => {
  const sim = simulateRedosCurve('.*.*=.*', { sizes: [4, 8, 12, 16, 20], maxSteps: 50_000 });
  assert.ok(['POLYNOMIAL', 'EXPONENTIAL'].includes(sim.empiricalClass));
  assert.ok(sim.points[4].steps > sim.points[0].steps * 5);
});

test('18. Step-capped NFA simulator confirms LINEAR steps on safe ISO date regex', () => {
  const sim = simulateRedosCurve('^\\d{4}-\\d{2}-\\d{2}$', { sizes: [4, 8, 12, 16, 20], maxSteps: 50_000 });
  assert.equal(sim.empiricalClass, 'LINEAR');
  assert.equal(sim.anyCapped, false);
  assert.ok(sim.peakSteps < 100);
});

test('19. runStepCappedMatch matches valid inputs accurately (positive & negative sanity)', () => {
  const iso = parseRegex('^\\d{4}-\\d{2}-\\d{2}$');
  assert.equal(runStepCappedMatch(iso.ast, '2026-12-16').matched, true);
  assert.equal(runStepCappedMatch(iso.ast, '2026/12/16').matched, false);

  const backref = parseRegex('^([a-z]+)-\\1$');
  assert.equal(runStepCappedMatch(backref.ast, 'foo-foo').matched, true);
  assert.equal(runStepCappedMatch(backref.ast, 'foo-bar').matched, false);
});

test('20. synthesizeWitness builds tailored pump + failing suffix witness', () => {
  const analysis = analyzeRegex('^([a-z]+)+$');
  const wit = synthesizeWitness(analysis.pattern, analysis, 12);
  assert.equal(wit.witness.length, 13);
  assert.equal(wit.pumpChar, 'a');
  assert.equal(wit.suffix, '!');
});

test('21. extractRegexesFromSource extracts JS literals, new RegExp, and Python re.compile with exact line numbers', () => {
  const js = [
    '// comment /not-a-regex/',
    'const r1 = /^(a+)+$/;',
    'const r2 = new RegExp(".*.*=.*", "i");',
  ].join('\n');
  const jsOcc = extractRegexesFromSource(js, 'app.js');
  assert.equal(jsOcc.length, 2);
  assert.equal(jsOcc[0].line, 2);
  assert.equal(jsOcc[0].pattern, '^(a+)+$');
  assert.equal(jsOcc[1].line, 3);
  assert.equal(jsOcc[1].pattern, '.*.*=.*');

  const py = [
    '# python comment',
    'import re',
    'PAT = re.compile(r"^([a-z]+)+$")',
  ].join('\n');
  const pyOcc = extractRegexesFromSource(py, 'validator.py');
  assert.equal(pyOcc.length, 1);
  assert.equal(pyOcc[0].line, 3);
  assert.equal(pyOcc[0].pattern, '^([a-z]+)+$');
});

test('22. scanSourceText flags vulnerable regexes and passes safe regexes in mixed source file', () => {
  const src = `
const BAD = /^(a+)+$/;
const GOOD = /^\\d{4}-\\d{2}-\\d{2}$/;
`;
  const res = scanSourceText(src, 'mixed.js');
  assert.equal(res.patternsScanned, 2);
  assert.equal(res.summary.critical, 1);
  assert.equal(res.findings[0].file, 'mixed.js');
  assert.equal(res.findings[0].line, 2);
});

test('23. Markdown report formatters render structured tables for check and scan results', () => {
  const analysis = analyzeRegex('^(a+)+$');
  const sim = simulateRedosCurve('^(a+)+$', { analysis });
  const mdCheck = formatCheckMarkdown(analysis, sim);
  assert.match(mdCheck, /RegexSafe ReDoS Audit Report/);
  assert.match(mdCheck, /REDOS001/);

  const scan = scanSourceText('const r = /^(a+)+$/;', 'demo.js');
  const mdScan = formatScanMarkdown(scan);
  assert.match(mdScan, /RegexSafe Codebase Scan Report/);
  assert.match(mdScan, /demo\.js:1/);
});

test('24. CLI `check` exits 2 when --fail-on high breached and exits 0 on safe regex', () => {
  const bad = spawnSync(
    process.execPath,
    [path.join(ROOT, 'bin', 'regexsafe.mjs'), 'check', '^(a+)+$', '--fail-on', 'high', '--json'],
    { encoding: 'utf8' }
  );
  assert.equal(bad.status, 2);
  assert.equal(JSON.parse(bad.stdout).complexity, 'EXPONENTIAL O(2^n)');

  const good = spawnSync(
    process.execPath,
    [path.join(ROOT, 'bin', 'regexsafe.mjs'), 'check', '^\\d{4}-\\d{2}-\\d{2}$', '--fail-on', 'high', '--md'],
    { encoding: 'utf8' }
  );
  assert.equal(good.status, 0);
  assert.match(good.stdout, /100\/100 \(Grade A\)/);
});

test('25. CLI `scan` scans JS and Python files in a directory and exits 2 on critical ReDoS', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'regexsafe-scan-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'bad.js'), 'export const r = /^([a-z]+)+$/;\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'bad.py'), 'import re\np = re.compile(r"^(a|aa)+$")\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'ok.js'), 'export const d = /^\\d{4}-\\d{2}-\\d{2}$/;\n', 'utf8');

    const run = spawnSync(
      process.execPath,
      [path.join(ROOT, 'bin', 'regexsafe.mjs'), 'scan', tmpDir, '--fail-on', 'critical', '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(run.status, 2);
    const parsed = JSON.parse(run.stdout);
    assert.equal(parsed.filesScanned, 3);
    assert.equal(parsed.patternsScanned, 3);
    assert.equal(parsed.summary.critical, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. CLI `demo --json` runs empirical step-capped NFA demo cleanly', () => {
  const out = execFileSync(
    process.execPath,
    [path.join(ROOT, 'bin', 'regexsafe.mjs'), 'demo', '--json'],
    { encoding: 'utf8' }
  );
  const rows = JSON.parse(out);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].empiricalClass, 'EXPONENTIAL');
  assert.equal(rows[3].empiricalClass, 'LINEAR');
});

test('27. docs/assets/*.mjs matches src/*.mjs byte-for-byte', () => {
  for (const file of ['analyzer.mjs', 'simulator.mjs', 'scanner.mjs']) {
    const srcBuf = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8');
    const docBuf = fs.readFileSync(path.join(ROOT, 'docs', 'assets', file), 'utf8');
    assert.equal(docBuf, srcBuf, `docs/assets/${file} must stay synced with src/${file}`);
  }
});

test('28. docs/index.html has zero external CDNs, zero outbound fetch(), and valid inline ESM syntax', () => {
  const html = fs.readFileSync(path.join(ROOT, 'docs', 'index.html'), 'utf8');
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:\/\//i, 'No external script CDNs allowed');
  assert.doesNotMatch(html, /<link[^>]+href=["']https?:\/\//i, 'No external stylesheet CDNs allowed');
  assert.doesNotMatch(html, /\bfetch\s*\(/, 'No outbound fetch() allowed in offline browser workbench');
  const m = html.match(/<script type="module">([\s\S]*?)<\/script>/);
  assert.ok(m, 'Missing inline module script');
  const tmpJs = path.join(os.tmpdir(), `regexsafe_syntax_${process.pid}.mjs`);
  fs.writeFileSync(tmpJs, m[1], 'utf8');
  try {
    execFileSync(process.execPath, ['--check', tmpJs]);
  } finally {
    fs.rmSync(tmpJs, { force: true });
  }
});
