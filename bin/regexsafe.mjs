#!/usr/bin/env node
/**
 * RegexSafe CLI — AST-Based ReDoS Auditor, Step-Capped NFA Witness Simulator & Codebase Scanner
 * Commands:
 *   regexsafe check "<pattern>" [--fail-on critical|high|medium|info] [--json] [--md]
 *   regexsafe scan <file-or-dir> [--fail-on critical|high|medium|info] [--json] [--md]
 *   regexsafe demo [--json]
 */

import fs from 'node:fs';
import path from 'node:path';
import { analyzeRegex, SEVERITY_RANK } from '../src/analyzer.mjs';
import { simulateRedosCurve } from '../src/simulator.mjs';
import {
  scanSourceText,
  shouldFailGate,
  formatCheckMarkdown,
  formatScanMarkdown,
} from '../src/scanner.mjs';

const SCAN_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py']);
const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.venv', '__pycache__']);

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const positional = [];
  const flags = {};
  for (let i = cmd === 'help' ? 0 : 1; i < args.length; i += 1) {
    const token = args[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else if (token === '-h') {
      flags.help = true;
    } else {
      positional.push(token);
    }
  }
  return { cmd: flags.help ? 'help' : cmd, positional, flags };
}

function collectSourceFiles(target) {
  const stat = fs.statSync(target);
  if (stat.isFile()) return [target];
  const out = [];
  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectSourceFiles(full));
    } else if (SCAN_EXTS.has(path.extname(entry.name).toLowerCase())) {
      out.push(full);
    }
  }
  out.sort();
  return out;
}

function printHelp() {
  console.log(`RegexSafe v1.0.0 — AST-Based ReDoS Auditor & Step-Capped NFA Witness Simulator

Usage:
  regexsafe check "<pattern>" [--fail-on critical|high|medium|info] [--json] [--md]
  regexsafe scan <file-or-dir> [--fail-on critical|high|medium|info] [--json] [--md]
  regexsafe demo [--json]

Exit Codes:
  0  Safe / below --fail-on threshold
  1  Usage or file error
  2  Vulnerability met or exceeded --fail-on severity threshold`);
}

function runCheck(pattern, flags) {
  const analysis = analyzeRegex(pattern);
  const sim = simulateRedosCurve(pattern, { analysis });
  const payload = {
    pattern: analysis.pattern,
    complexity: analysis.complexity,
    score: analysis.score,
    grade: analysis.grade,
    summary: analysis.summary,
    findings: analysis.findings,
    safeRewrite: analysis.safeRewrite,
    simulation: sim,
  };

  if (flags.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (flags.md) {
    console.log(formatCheckMarkdown(analysis, sim));
  } else {
    console.log(`RegexSafe Check: ${analysis.pattern}`);
    console.log(
      `Complexity: ${analysis.complexity} | Empirical NFA: ${sim.empiricalClass} (peak ${sim.peakSteps}${sim.anyCapped ? '+' : ''} steps / cap ${sim.maxSteps})`
    );
    console.log(`Score: ${analysis.score}/100 (Grade ${analysis.grade}) | Witness: ${sim.witnessPreview}`);
    console.log(
      `Steps curve: ${sim.points.map((p) => `n=${p.n}:${p.steps}${p.capped ? '(CAP)' : ''}`).join(', ')}`
    );
    for (const f of analysis.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
    }
    if (analysis.findings.length > 0) {
      console.log(`Suggested Rewrite: ${analysis.safeRewrite}`);
    }
  }

  if (flags['fail-on'] && shouldFailGate(analysis.findings, String(flags['fail-on']))) {
    process.exitCode = 2;
  }
}

function runScan(targetPath, flags) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    console.error(`Error: path not found: ${abs}`);
    process.exitCode = 1;
    return;
  }
  const files = collectSourceFiles(abs);
  const allFindings = [];
  const allPatterns = [];

  for (const f of files) {
    const rel = path.relative(process.cwd(), f) || path.basename(f);
    const res = scanSourceText(fs.readFileSync(f, 'utf8'), rel);
    allPatterns.push(...res.patterns);
    allFindings.push(...res.findings);
  }

  allFindings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );

  const combined = {
    filesScanned: files.length,
    patternsScanned: allPatterns.length,
    patterns: allPatterns,
    summary: {
      critical: allFindings.filter((f) => f.severity === 'critical').length,
      high: allFindings.filter((f) => f.severity === 'high').length,
      medium: allFindings.filter((f) => f.severity === 'medium').length,
      info: allFindings.filter((f) => f.severity === 'info').length,
      total: allFindings.length,
    },
    findings: allFindings,
  };

  if (flags.json) {
    console.log(JSON.stringify(combined, null, 2));
  } else if (flags.md) {
    console.log(formatScanMarkdown(combined));
  } else {
    console.log(
      `RegexSafe Scan: ${combined.filesScanned} file(s), ${combined.patternsScanned} regex(es) -> ${combined.summary.critical} critical, ${combined.summary.high} high, ${combined.summary.medium} medium, ${combined.summary.info} info`
    );
    for (const f of combined.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} /${f.pattern}/ — ${f.title}`);
    }
  }

  if (flags['fail-on'] && shouldFailGate(combined.findings, String(flags['fail-on']))) {
    process.exitCode = 2;
  }
}

function runDemo(flags) {
  const samples = [
    { name: 'Exponential Bomb', pattern: '^(a+)+$' },
    { name: 'Overlapping Alternation', pattern: '^(a|aa)+$' },
    { name: 'Polynomial Wildcard', pattern: '.*.*=.*' },
    { name: 'Safe Linear ISO Date', pattern: '^\\d{4}-\\d{2}-\\d{2}$' },
  ];
  const out = samples.map((s) => {
    const analysis = analyzeRegex(s.pattern);
    const sim = simulateRedosCurve(s.pattern, { analysis });
    return {
      name: s.name,
      pattern: analysis.pattern,
      staticComplexity: analysis.complexity,
      empiricalClass: sim.empiricalClass,
      score: analysis.score,
      grade: analysis.grade,
      witness: sim.witnessPreview,
      peakSteps: sim.peakSteps,
      capped: sim.anyCapped,
      curve: sim.points.map((p) => `n=${p.n}:${p.steps}${p.capped ? '(CAP)' : ''}`).join(' -> '),
    };
  });

  if (flags.json) {
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  console.log('RegexSafe Empirical Step-Capped NFA Demo (maxSteps=50,000, zero hang)');
  console.log('---------------------------------------------------------------------');
  for (const row of out) {
    console.log(`${row.name.padEnd(24)} | /${row.pattern}/ -> ${row.staticComplexity} | NFA=${row.empiricalClass} | ${row.curve}`);
  }
}

function main() {
  const { cmd, positional, flags } = parseArgs(process.argv);
  if (cmd === 'check') {
    if (!positional[0]) {
      console.error('Error: check requires a regex pattern argument');
      process.exitCode = 1;
      return;
    }
    runCheck(positional[0], flags);
  } else if (cmd === 'scan') {
    if (!positional[0]) {
      console.error('Error: scan requires a file or directory path');
      process.exitCode = 1;
      return;
    }
    runScan(positional[0], flags);
  } else if (cmd === 'demo') {
    runDemo(flags);
  } else {
    printHelp();
  }
}

try {
  main();
} catch (err) {
  console.error(`RegexSafe error: ${err?.message || err}`);
  process.exitCode = 1;
}
