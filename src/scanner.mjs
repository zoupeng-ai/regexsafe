/**
 * RegexSafe — Offline JS/TS/Python Codebase Regex Scanner, Markdown Reporter & Presets
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node & browser).
 */

import { analyzeRegex, SEVERITY_RANK } from './analyzer.mjs';
import { simulateRedosCurve } from './simulator.mjs';

/**
 * Extract regex literals (`/pat/flags`), `new RegExp("...")`, and Python `re.compile(...)`
 * from source text with exact 1-based line numbers.
 */
export function extractRegexesFromSource(sourceText, fileName = 'input.js') {
  const lines = String(sourceText || '').replace(/\r\n/g, '\n').split('\n');
  const isPython = /\.py$/i.test(fileName);
  const extracted = [];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (isPython && trimmed.startsWith('#')) continue;
    if (!isPython && (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*'))) continue;

    // 1. JS/TS: new RegExp("..." or '...')
    const regCtorRe = /\bnew\s+RegExp\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1(?:\s*,\s*(['"])([gimsuydv]*)\3)?\s*\)/g;
    let m;
    while ((m = regCtorRe.exec(line)) !== null) {
      // Unescape JS string double-backslashes
      const pattern = m[2].replace(/\\\\/g, '\\');
      extracted.push({
        file: fileName,
        line: lineNo,
        kind: 'new RegExp',
        pattern,
        flags: m[4] || '',
      });
    }

    // 2. Python: re.compile / re.match / re.search / re.fullmatch / re.sub(r"..." or "...")
    const pyRe = /\bre\.(?:compile|match|search|fullmatch|findall|sub)\s*\(\s*r?(['"])((?:\\.|(?!\1).)+)\1/g;
    while ((m = pyRe.exec(line)) !== null) {
      const isRaw = /r['"]$/.test(line.slice(0, m.index + m[0].indexOf(m[1]) + 1));
      const pattern = isRaw ? m[2] : m[2].replace(/\\\\/g, '\\');
      extracted.push({
        file: fileName,
        line: lineNo,
        kind: 'python re',
        pattern,
        flags: '',
      });
    }

    // 3. JS/TS regex literal `/pattern/flags` (preceded by =, (, :, ,, [, return, ?, !, &&, ||, or line start)
    if (!isPython) {
      const litRe = /(?:^|[=(:,\[?!&|]|\breturn\s+)\s*\/((?:\\.|\[(?:\\.|[^\]])*\]|[^/\n\\])+)\/([gimsuydv]*)(?=\s*(?:[;,.)\]}]|$|\.(?:test|exec|match|replace)))/g;
      while ((m = litRe.exec(line)) !== null) {
        const pat = m[1];
        // Ignore URL paths or obvious division comments
        if (!pat || pat.startsWith('/') || pat.startsWith('*')) continue;
        extracted.push({
          file: fileName,
          line: lineNo,
          kind: 'literal',
          pattern: pat,
          flags: m[2] || '',
        });
      }
    }
  }

  return extracted;
}

/**
 * Scan source text, audit every extracted regex via AST + bounded NFA simulation.
 */
export function scanSourceText(sourceText, fileName = 'input.js', options = {}) {
  const occurrences = extractRegexesFromSource(sourceText, fileName);
  const findings = [];
  const patternsAudited = [];

  for (const occ of occurrences) {
    const raw = occ.flags ? `/${occ.pattern}/${occ.flags}` : occ.pattern;
    const analysis = analyzeRegex(raw);
    const sim =
      analysis.findings.length > 0 && options.simulate !== false
        ? simulateRedosCurve(raw, { analysis, sizes: [4, 8, 12, 16], maxSteps: options.maxSteps ?? 25_000 })
        : null;

    patternsAudited.push({
      file: occ.file,
      line: occ.line,
      kind: occ.kind,
      pattern: analysis.pattern,
      complexity: analysis.complexity,
      score: analysis.score,
      grade: analysis.grade,
      findingCount: analysis.findings.length,
      peakSteps: sim ? sim.peakSteps : null,
      empiricalClass: sim ? sim.empiricalClass : 'LINEAR',
    });

    for (const f of analysis.findings) {
      findings.push({
        ...f,
        file: occ.file,
        line: occ.line,
        pattern: analysis.pattern,
        safeRewrite: analysis.safeRewrite,
        peakSteps: sim ? sim.peakSteps : null,
        witnessPreview: sim ? sim.witnessPreview : null,
      });
    }
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );

  return {
    file: fileName,
    patternsScanned: patternsAudited.length,
    patterns: patternsAudited,
    summary: {
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      info: findings.filter((f) => f.severity === 'info').length,
      total: findings.length,
    },
    findings,
  };
}

export function shouldFailGate(findings, failOn = null) {
  if (!failOn) return false;
  const threshold = SEVERITY_RANK[String(failOn).toLowerCase()];
  if (!threshold) return false;
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
}

export function formatCheckMarkdown(analysis, sim) {
  const lines = [
    `## RegexSafe ReDoS Audit Report`,
    '',
    `- **Pattern:** \`${analysis.pattern}\``,
    `- **Complexity:** **${analysis.complexity}** (Empirical NFA: **${sim.empiricalClass}**, Peak Steps: \`${sim.peakSteps}${sim.anyCapped ? '+' : ''}\` capped at \`${sim.maxSteps}\`)`,
    `- **Security Score:** **${analysis.score}/100 (Grade ${analysis.grade})**`,
    `- **Attack Witness:** \`${sim.witnessPreview}\``,
    '',
  ];

  if (analysis.findings.length === 0) {
    lines.push('No ReDoS or regex defects detected — safe linear-time pattern.');
  } else {
    lines.push('| Rule | Severity | Complexity | Finding |');
    lines.push('| :--- | :---: | :--- | :--- |');
    for (const f of analysis.findings) {
      lines.push(`| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.complexity} | ${f.title} |`);
    }
    lines.push('', '### Safe Linear-Time Rewrite', '', '```regex', analysis.safeRewrite, '```');
  }
  return lines.join('\n');
}

export function formatScanMarkdown(scanResult) {
  const lines = [
    `## RegexSafe Codebase Scan Report`,
    '',
    `- **Patterns Scanned:** ${scanResult.patternsScanned}`,
    `- **Findings:** ${scanResult.summary.critical} Critical · ${scanResult.summary.high} High · ${scanResult.summary.medium} Medium · ${scanResult.summary.info} Info`,
    '',
  ];
  if (scanResult.findings.length === 0) {
    lines.push('No ReDoS vulnerabilities detected across scanned files.');
  } else {
    lines.push('| Location | Rule | Severity | Pattern | Issue |');
    lines.push('| :--- | :--- | :---: | :--- | :--- |');
    for (const f of scanResult.findings) {
      lines.push(
        `| \`${f.file}:${f.line}\` | \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | \`${f.pattern}\` | ${f.title} |`
      );
    }
  }
  return lines.join('\n');
}

export const PRESETS = Object.freeze({
  exponentialBomb: {
    mode: 'check',
    labelEn: 'Classic (a+)+$ Exponential Bomb',
    labelZh: '经典 (a+)+$ 指数级回溯炸弹',
    pattern: '^(a+)+$',
  },
  overlappingEmail: {
    mode: 'check',
    labelEn: 'Overlapping Email ReDoS',
    labelZh: '邮箱正则嵌套量词 ReDoS',
    pattern: '^([a-zA-Z0-9._%+-]+)+@example.com$',
  },
  polynomialWildcard: {
    mode: 'check',
    labelEn: 'Polynomial .*.*= Wildcard',
    labelZh: '多项式 .*.*= 通配符回溯',
    pattern: '.*.*=.*',
  },
  safeIsoDate: {
    mode: 'check',
    labelEn: 'Safe Linear ISO Date ^\\d{4}-\\d{2}-\\d{2}$ (0 Risk)',
    labelZh: '安全线性 ISO 日期正则（零风险）',
    pattern: '^\\d{4}-\\d{2}-\\d{2}$',
  },
  multiFileSource: {
    mode: 'scan',
    labelEn: 'Multi-File JS/Py Source Scan',
    labelZh: 'JS / Python 源码正则批量扫描',
    source: `// routes/auth.js
const EMAIL_RE = /^([a-zA-Z0-9._-]+)+@company.com$/;
const SAFE_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const kvParser = new RegExp(".*.*=.*");
// Python equivalent:
// header_re = re.compile(r"(a|aa)+$")
`,
  },
});
