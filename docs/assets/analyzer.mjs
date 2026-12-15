/**
 * RegexSafe — Recursive-Descent Regex AST Parser & Static ReDoS Analyzer
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node & browser).
 */

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  info: 1,
});

export const SEVERITY_WEIGHT = Object.freeze({
  critical: 35,
  high: 20,
  medium: 10,
  info: 3,
});

// 128-bit ASCII bitset helpers (Uint32Array(4)) for exact O(1) charset overlap detection
export function emptyCharSet() {
  return new Uint32Array(4);
}

export function fullAsciiCharSet(includeNewline = false) {
  const cs = new Uint32Array(4);
  for (let c = 0; c < 128; c += 1) {
    if (!includeNewline && (c === 10 || c === 13)) continue;
    cs[c >>> 5] |= 1 << (c & 31);
  }
  return cs;
}

export function addChar(cs, code) {
  if (code >= 0 && code < 128) {
    cs[code >>> 5] |= 1 << (code & 31);
  }
}

export function addRange(cs, start, end) {
  const lo = Math.max(0, Math.min(start, end));
  const hi = Math.min(127, Math.max(start, end));
  for (let c = lo; c <= hi; c += 1) {
    cs[c >>> 5] |= 1 << (c & 31);
  }
}

export function unionCharSets(a, b) {
  const out = new Uint32Array(4);
  for (let i = 0; i < 4; i += 1) out[i] = (a[i] | b[i]) >>> 0;
  return out;
}

export function intersectCharSets(a, b) {
  const out = new Uint32Array(4);
  for (let i = 0; i < 4; i += 1) out[i] = (a[i] & b[i]) >>> 0;
  return out;
}

export function invertCharSet(a) {
  const out = new Uint32Array(4);
  for (let i = 0; i < 4; i += 1) out[i] = (~a[i]) >>> 0;
  return out;
}

export function charSetIsEmpty(cs) {
  return (cs[0] | cs[1] | cs[2] | cs[3]) === 0;
}

export function charSetsOverlap(a, b) {
  return ((a[0] & b[0]) | (a[1] & b[1]) | (a[2] & b[2]) | (a[3] & b[3])) !== 0;
}

export function charSetHas(cs, code) {
  if (code < 0 || code >= 128) return false;
  return Boolean((cs[code >>> 5] >>> (code & 31)) & 1);
}

export function pickSampleChar(cs) {
  const preferred = 'ab01 _-./@xy';
  for (const ch of preferred) {
    if (charSetHas(cs, ch.charCodeAt(0))) return ch;
  }
  for (let c = 33; c < 127; c += 1) {
    if (charSetHas(cs, c)) return String.fromCharCode(c);
  }
  for (let c = 0; c < 128; c += 1) {
    if (charSetHas(cs, c)) return String.fromCharCode(c);
  }
  return 'a';
}

export function escapeCharSet(kind) {
  const cs = emptyCharSet();
  if (kind === 'd' || kind === 'D') {
    addRange(cs, 48, 57);
    return kind === 'd' ? cs : invertCharSet(cs);
  }
  if (kind === 'w' || kind === 'W') {
    addRange(cs, 48, 57);
    addRange(cs, 65, 90);
    addRange(cs, 97, 122);
    addChar(cs, 95);
    return kind === 'w' ? cs : invertCharSet(cs);
  }
  if (kind === 's' || kind === 'S') {
    for (const c of [9, 10, 11, 12, 13, 32]) addChar(cs, c);
    return kind === 's' ? cs : invertCharSet(cs);
  }
  return cs;
}

function decodeEscapeChar(ch) {
  if (ch === 'n') return '\n';
  if (ch === 'r') return '\r';
  if (ch === 't') return '\t';
  if (ch === 'f') return '\f';
  if (ch === 'v') return '\v';
  return ch;
}

/**
 * Strip optional JS `/pattern/flags` wrapper if given.
 */
export function unwrapRegexInput(raw) {
  const s = String(raw ?? '');
  if (s.length >= 2 && s.startsWith('/')) {
    const lastSlash = s.lastIndexOf('/');
    if (lastSlash > 0) {
      const flags = s.slice(lastSlash + 1);
      if (/^[gimsuydv]*$/.test(flags)) {
        return { pattern: s.slice(1, lastSlash), flags };
      }
    }
  }
  return { pattern: s, flags: '' };
}

/**
 * Recursive-descent Regex AST Parser.
 */
export function parseRegex(rawPattern) {
  const { pattern, flags } = unwrapRegexInput(rawPattern);
  let pos = 0;
  let captureCounter = 0;

  function parseAlt() {
    const branches = [parseSeq()];
    while (pos < pattern.length && pattern[pos] === '|') {
      pos += 1;
      branches.push(parseSeq());
    }
    if (branches.length === 1) return branches[0];
    return { type: 'Alt', branches };
  }

  function parseSeq() {
    const items = [];
    while (pos < pattern.length) {
      const ch = pattern[pos];
      if (ch === ')' || ch === '|') break;
      const atom = parseAtom();
      if (!atom) break;
      const node = parseQuantifier(atom);
      items.push(node);
    }
    if (items.length === 1) return items[0];
    return { type: 'Seq', items };
  }

  function parseQuantifier(atom) {
    if (pos >= pattern.length) return atom;
    if (atom.type === 'Anchor') return atom;
    const ch = pattern[pos];
    let min = null;
    let max = null;
    let raw = '';

    if (ch === '*') {
      min = 0;
      max = Infinity;
      raw = '*';
      pos += 1;
    } else if (ch === '+') {
      min = 1;
      max = Infinity;
      raw = '+';
      pos += 1;
    } else if (ch === '?') {
      min = 0;
      max = 1;
      raw = '?';
      pos += 1;
    } else if (ch === '{') {
      const m = pattern.slice(pos).match(/^\{(\d+)(?:,(\d*))?\}/);
      if (m) {
        min = Number(m[1]);
        if (m[2] === undefined) {
          max = min;
        } else if (m[2] === '') {
          max = Infinity;
        } else {
          max = Number(m[2]);
        }
        raw = m[0];
        pos += m[0].length;
      }
    }

    if (min === null) return atom;

    let lazy = false;
    if (pos < pattern.length && pattern[pos] === '?') {
      lazy = true;
      raw += '?';
      pos += 1;
    }
    return {
      type: 'Quant',
      child: atom,
      min,
      max,
      lazy,
      raw,
    };
  }

  function parseCharClass() {
    const startPos = pos;
    pos += 1; // skip '['
    let negated = false;
    if (pos < pattern.length && pattern[pos] === '^') {
      negated = true;
      pos += 1;
    }

    const cs = emptyCharSet();
    let hasDuplicates = false;
    const seenSingles = new Set();

    function readClassUnit() {
      if (pos >= pattern.length) return null;
      const ch = pattern[pos];
      if (ch === '\\' && pos + 1 < pattern.length) {
        pos += 1;
        const esc = pattern[pos++];
        if ('dDwWsS'.includes(esc)) {
          return { kind: 'shorthand', code: esc };
        }
        const decoded = decodeEscapeChar(esc);
        return { kind: 'char', char: decoded, code: decoded.charCodeAt(0) };
      }
      pos += 1;
      return { kind: 'char', char: ch, code: ch.charCodeAt(0) };
    }

    let first = true;
    while (pos < pattern.length) {
      if (pattern[pos] === ']' && !first) {
        pos += 1;
        break;
      }
      first = false;
      const unit = readClassUnit();
      if (!unit) break;

      if (
        unit.kind === 'char' &&
        pos + 1 < pattern.length &&
        pattern[pos] === '-' &&
        pattern[pos + 1] !== ']'
      ) {
        pos += 1; // skip '-'
        const endUnit = readClassUnit();
        if (endUnit && endUnit.kind === 'char') {
          for (let c = Math.min(unit.code, endUnit.code); c <= Math.max(unit.code, endUnit.code); c += 1) {
            if (charSetHas(cs, c)) hasDuplicates = true;
            addChar(cs, c);
          }
          continue;
        }
      }

      if (unit.kind === 'shorthand') {
        const sub = escapeCharSet(unit.code);
        if (charSetsOverlap(cs, sub)) hasDuplicates = true;
        for (let i = 0; i < 4; i += 1) cs[i] |= sub[i];
      } else {
        if (seenSingles.has(unit.code) || charSetHas(cs, unit.code)) {
          hasDuplicates = true;
        }
        seenSingles.add(unit.code);
        addChar(cs, unit.code);
      }
    }

    const finalCs = negated ? invertCharSet(cs) : cs;
    return {
      type: 'CharClass',
      negated,
      charSet: finalCs,
      hasDuplicates,
      raw: pattern.slice(startPos, pos),
    };
  }

  function parseAtom() {
    if (pos >= pattern.length) return null;
    const ch = pattern[pos];

    if (ch === '^' || ch === '$') {
      pos += 1;
      return { type: 'Anchor', value: ch };
    }

    if (ch === '.') {
      pos += 1;
      return { type: 'Dot', charSet: fullAsciiCharSet(flags.includes('s')) };
    }

    if (ch === '[') {
      return parseCharClass();
    }

    if (ch === '(') {
      pos += 1;
      let kind = 'capture';
      let index = null;
      if (pattern[pos] === '?') {
        if (pattern.slice(pos, pos + 3) === '?<=') {
          kind = 'lookbehind';
          pos += 3;
        } else if (pattern.slice(pos, pos + 3) === '?<!') {
          kind = 'neg_lookbehind';
          pos += 3;
        } else if (pattern.slice(pos, pos + 2) === '?:') {
          kind = 'noncapture';
          pos += 2;
        } else if (pattern.slice(pos, pos + 2) === '?=') {
          kind = 'lookahead';
          pos += 2;
        } else if (pattern.slice(pos, pos + 2) === '?!') {
          kind = 'neg_lookahead';
          pos += 2;
        } else if (pattern.slice(pos, pos + 2) === '?<') {
          const endName = pattern.indexOf('>', pos + 2);
          if (endName !== -1) {
            kind = 'capture';
            index = ++captureCounter;
            pos = endName + 1;
          }
        }
      } else {
        index = ++captureCounter;
      }
      const body = parseAlt();
      if (pos < pattern.length && pattern[pos] === ')') {
        pos += 1;
      }
      return { type: 'Group', kind, capturing: kind === 'capture', index, body };
    }

    if (ch === '\\') {
      pos += 1;
      if (pos >= pattern.length) {
        return { type: 'Literal', char: '\\', charSet: singleCharSet('\\') };
      }
      const esc = pattern[pos++];
      if (esc === 'b' || esc === 'B') {
        return { type: 'Anchor', value: `\\${esc}` };
      }
      if ('123456789'.includes(esc)) {
        return { type: 'Backref', index: Number(esc), raw: `\\${esc}` };
      }
      if ('dDwWsS'.includes(esc)) {
        return { type: 'Escape', kind: esc, raw: `\\${esc}`, charSet: escapeCharSet(esc) };
      }
      const decoded = decodeEscapeChar(esc);
      return { type: 'Literal', char: decoded, escaped: true, charSet: singleCharSet(decoded) };
    }

    pos += 1;
    return { type: 'Literal', char: ch, escaped: false, charSet: singleCharSet(ch) };
  }

  const ast = parseAlt();
  return { pattern, flags, ast, captureCount: captureCounter };
}

function singleCharSet(ch) {
  const cs = emptyCharSet();
  addChar(cs, ch.charCodeAt(0));
  return cs;
}

/**
 * Compute the union of characters that a subexpression can consume.
 */
export function matchedCharSet(node) {
  if (!node) return emptyCharSet();
  switch (node.type) {
    case 'Literal':
    case 'Dot':
    case 'CharClass':
    case 'Escape':
      return node.charSet;
    case 'Anchor':
      return emptyCharSet();
    case 'Backref':
      return fullAsciiCharSet(false);
    case 'Quant':
      return matchedCharSet(node.child);
    case 'Group':
      if (node.kind.includes('look')) return emptyCharSet();
      return matchedCharSet(node.body);
    case 'Seq': {
      let cs = emptyCharSet();
      for (const item of node.items) cs = unionCharSets(cs, matchedCharSet(item));
      return cs;
    }
    case 'Alt': {
      let cs = emptyCharSet();
      for (const br of node.branches) cs = unionCharSets(cs, matchedCharSet(br));
      return cs;
    }
    default:
      return emptyCharSet();
  }
}

export function canMatchEmpty(node) {
  if (!node) return true;
  switch (node.type) {
    case 'Literal':
    case 'Dot':
    case 'CharClass':
    case 'Escape':
      return false;
    case 'Anchor':
    case 'Backref':
      return true;
    case 'Quant':
      return node.min === 0 || canMatchEmpty(node.child);
    case 'Group':
      if (node.kind.includes('look')) return true;
      return canMatchEmpty(node.body);
    case 'Seq':
      return node.items.every((i) => canMatchEmpty(i));
    case 'Alt':
      return node.branches.some((b) => canMatchEmpty(b));
    default:
      return false;
  }
}

export function firstCharSet(node) {
  if (!node) return emptyCharSet();
  switch (node.type) {
    case 'Literal':
    case 'Dot':
    case 'CharClass':
    case 'Escape':
      return node.charSet;
    case 'Anchor':
      return emptyCharSet();
    case 'Backref':
      return fullAsciiCharSet(false);
    case 'Quant':
      return firstCharSet(node.child);
    case 'Group':
      if (node.kind.includes('look')) return emptyCharSet();
      return firstCharSet(node.body);
    case 'Alt': {
      let cs = emptyCharSet();
      for (const br of node.branches) cs = unionCharSets(cs, firstCharSet(br));
      return cs;
    }
    case 'Seq': {
      let cs = emptyCharSet();
      for (const item of node.items) {
        cs = unionCharSets(cs, firstCharSet(item));
        if (!canMatchEmpty(item)) break;
      }
      return cs;
    }
    default:
      return emptyCharSet();
  }
}

function isRepeatingQuant(node) {
  return node?.type === 'Quant' && node.max > 1;
}

function isUnboundedQuant(node) {
  return node?.type === 'Quant' && node.max === Infinity;
}

function containsRepeatingQuant(node, allowBounded = true) {
  if (!node) return null;
  if (node.type === 'Quant') {
    if (node.max === Infinity || (allowBounded && node.max >= 2 && node.max !== node.min)) {
      return node;
    }
    return containsRepeatingQuant(node.child, allowBounded);
  }
  if (node.type === 'Group') {
    if (node.kind.includes('look')) return null;
    return containsRepeatingQuant(node.body, allowBounded);
  }
  if (node.type === 'Seq') {
    for (const item of node.items) {
      const hit = containsRepeatingQuant(item, allowBounded);
      if (hit) return hit;
    }
  }
  if (node.type === 'Alt') {
    for (const br of node.branches) {
      const hit = containsRepeatingQuant(br, allowBounded);
      if (hit) return hit;
    }
  }
  return null;
}

function containsBackref(node) {
  if (!node) return false;
  if (node.type === 'Backref') return true;
  if (node.type === 'Quant') return containsBackref(node.child);
  if (node.type === 'Group') return containsBackref(node.body);
  if (node.type === 'Seq') return node.items.some(containsBackref);
  if (node.type === 'Alt') return node.branches.some(containsBackref);
  return false;
}

/**
 * Analyze a regex pattern for ReDoS vulnerabilities & regex defects using its AST.
 */
export function analyzeRegex(rawPattern) {
  const parsed = parseRegex(rawPattern);
  const { pattern, flags, ast } = parsed;
  const findings = [];
  let pumpChar = 'a';

  function walk(node, inUnboundedQuant = false) {
    if (!node) return;

    if (node.type === 'Quant') {
      const outerUnbounded = isUnboundedQuant(node);

      // REDOS001: Nested Quantifiers (Star Height >= 2)
      if (outerUnbounded) {
        const innerQuant = containsRepeatingQuant(node.child, true);
        if (innerQuant) {
          const cs = matchedCharSet(innerQuant);
          if (!charSetIsEmpty(cs)) {
            pumpChar = pickSampleChar(cs);
            findings.push({
              ruleId: 'REDOS001',
              severity: 'critical',
              complexity: 'EXPONENTIAL O(2^n)',
              title: 'Nested Quantifiers (Star Height >= 2 — Exponential ReDoS)',
              detail: `An outer unbounded quantifier (\`${node.raw}\`) wraps an inner repeating quantifier (\`${innerQuant.raw}\`), creating O(2^n) partition ambiguity on non-matching input.`,
              remediation: 'Collapse nested quantifiers into a single linear quantifier (e.g. `(a+)+` -> `a+`), or separate repeating segments with an unambiguous disjoint delimiter.',
              pumpChar,
            });
          }
        }
      }

      // REDOS002: Overlapping Alternation Under Repetition (plus complementary catch-all alternation like (\s|\S)+)
      if (outerUnbounded) {
        const target = node.child.type === 'Group' ? node.child.body : node.child;
        if (target && target.type === 'Alt' && target.branches.length >= 2) {
          let overlapFound = false;
          let unionAll = emptyCharSet();
          for (let i = 0; i < target.branches.length && !overlapFound; i += 1) {
            const csA = firstCharSet(target.branches[i]);
            unionAll = unionCharSets(unionAll, csA);
            for (let j = i + 1; j < target.branches.length; j += 1) {
              const csB = firstCharSet(target.branches[j]);
              const inter = intersectCharSets(csA, csB);
              if (!charSetIsEmpty(inter)) {
                overlapFound = true;
                pumpChar = pickSampleChar(inter);
                findings.push({
                  ruleId: 'REDOS002',
                  severity: 'critical',
                  complexity: 'EXPONENTIAL O(2^n)',
                  title: 'Overlapping Alternation Under Repetition (Exponential ReDoS)',
                  detail: `Repeated alternation \`(|)\`${node.raw} has branches matching overlapping starting characters (e.g. '${pumpChar}'), yielding exponential O(2^n) backtracking paths.`,
                  remediation: 'Make alternation branches strictly disjoint on their first character, or merge overlapping character classes into one `[...]+`.',
                  pumpChar,
                });
                break;
              }
            }
          }
          // Catch complementary catch-all alternation like (\s|\S)+ / (\d|\D)+ / (\w|\W)+
          if (!overlapFound && ((unionAll[0] & unionAll[1] & unionAll[2] & unionAll[3]) >>> 0) === 0xffffffff) {
            pumpChar = 'a';
            findings.push({
              ruleId: 'REDOS002',
              severity: 'critical',
              complexity: 'EXPONENTIAL O(2^n)',
              title: 'Repeated Catch-All Alternation (`(\\s|\\S)+` / `(\\w|\\W)+` Backtracking Risk)',
              detail: `Repeated complementary alternation \`(|)\`${node.raw} matches every character through branching NFA states, creating severe backtracking overhead on non-matching suffixes.`,
              remediation: 'Replace `(\\s|\\S)+` with a single character class `[\\s\\S]+` (or bounded length/negated class).',
              pumpChar,
            });
          }
        }
      }

      // REDOS004: Backreference inside quantified group or quantified backreference
      if (isRepeatingQuant(node) && containsBackref(node.child)) {
        findings.push({
          ruleId: 'REDOS004',
          severity: 'high',
          complexity: 'EXPONENTIAL O(2^n)',
          title: 'Quantified Backreference / Backreference Inside Repetition',
          detail: 'Combining backreferences (`\\1`) with repetition is NP-complete in general and can trigger catastrophic backtracking.',
          remediation: 'Avoid quantified backreferences on untrusted input; validate repeated tokens programmatically after a linear split.',
          pumpChar: 'a',
        });
      }

      walk(node.child, inUnboundedQuant || outerUnbounded);
      return;
    }

    if (node.type === 'Seq') {
      // REDOS003: Adjacent (or optionally separated) overlapping unbounded quantifiers
      for (let i = 0; i < node.items.length; i += 1) {
        const left = node.items[i];
        if (!isUnboundedQuant(left)) continue;
        const leftCs = matchedCharSet(left);
        if (charSetIsEmpty(leftCs)) continue;

        for (let j = i + 1; j < node.items.length; j += 1) {
          const right = node.items[j];
          if (isUnboundedQuant(right)) {
            const rightCs = matchedCharSet(right);
            const inter = intersectCharSets(leftCs, rightCs);
            if (!charSetIsEmpty(inter)) {
              const sample = pickSampleChar(inter);
              pumpChar = sample;
              findings.push({
                ruleId: 'REDOS003',
                severity: 'high',
                complexity: 'POLYNOMIAL O(n^2)',
                title: 'Adjacent Overlapping Unbounded Quantifiers (Polynomial ReDoS)',
                detail: `Two unbounded quantifiers in sequence can both consume '${sample}', causing O(n^2) (or higher) backtracking when a later token fails.`,
                remediation: 'Use negated character classes (e.g. `[^=]*=` instead of `.*.*=`) or tighten delimiters so adjacent quantifiers are disjoint.',
                pumpChar: sample,
              });
              break;
            }
          }
          if (!canMatchEmpty(right)) {
            // Check if intermediate node is a single character/literal that still overlaps? No — strict non-empty separator breaks adjacency unless it also overlaps AND is unbounded
            break;
          }
        }
      }

      for (const item of node.items) walk(item, inUnboundedQuant);
      return;
    }

    if (node.type === 'Group') {
      walk(node.body, inUnboundedQuant);
      return;
    }

    if (node.type === 'Alt') {
      for (const br of node.branches) walk(br, inUnboundedQuant);
      return;
    }

    if (node.type === 'CharClass' && node.hasDuplicates) {
      findings.push({
        ruleId: 'REG001',
        severity: 'info',
        complexity: 'LINEAR O(n)',
        title: `Duplicate characters or overlapping ranges in character class \`${node.raw}\``,
        detail: 'Redundant characters inside `[...]` often indicate a typo or unintended range overlap.',
        remediation: 'Deduplicate ranges and characters inside the character class.',
      });
    }
  }

  walk(ast, false);

  // REDOS005: Unanchored leading/trailing wildcard (`.*foo.*` or leading `.*` without anchor)
  const hasLeadingAnchor = /^\^/.test(pattern);
  const hasTrailingAnchor = /\$$/.test(pattern) && !/\\\$$/.test(pattern);
  const hasUnanchoredWildcard =
    (!hasLeadingAnchor && /^\.[*+]/.test(pattern)) ||
    (!hasTrailingAnchor && /\.[*+]$/.test(pattern) && /\.[*+].+\.[*+]/.test(pattern));
  if (hasUnanchoredWildcard && !findings.some((f) => f.ruleId === 'REDOS003')) {
    findings.push({
      ruleId: 'REDOS005',
      severity: 'medium',
      complexity: 'POLYNOMIAL O(n^2)',
      title: 'Unanchored Leading/Trailing Wildcard (`.*` / `.+`)',
      detail: 'Unanchored `.*` or `.+` forces the regex engine to retry starting positions across the entire string on non-matching input (O(n^2) worst case).',
      remediation: 'Remove unnecessary leading/trailing `.*`, anchor with `^...$`, or cap untrusted input length before matching.',
      pumpChar: 'a',
    });
  }

  // REG001: Unescaped dot before common TLD in domain/email regex
  if (/(?<!\\)\.(?:com|org|net|io|dev|gov|edu|cn)\b/i.test(pattern)) {
    findings.push({
      ruleId: 'REG001',
      severity: 'info',
      complexity: 'LINEAR O(n)',
      title: 'Unescaped dot `.` before domain TLD (matches any character)',
      detail: 'An unescaped `.` in patterns like `example.com` matches `exampleXcom` as well as `example.com`.',
      remediation: 'Escape literal domain dots as `\\.` (e.g. `example\\.com`).',
    });
  }

  // Deduplicate identical ruleId+title pairs
  const deduped = [];
  const seenKey = new Set();
  for (const f of findings) {
    const k = `${f.ruleId}|${f.title}`;
    if (!seenKey.has(k)) {
      seenKey.add(k);
      deduped.push(f);
    }
  }
  deduped.sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));

  let complexity = 'LINEAR O(n)';
  if (deduped.some((f) => f.complexity === 'EXPONENTIAL O(2^n)')) {
    complexity = 'EXPONENTIAL O(2^n)';
  } else if (deduped.some((f) => f.complexity === 'POLYNOMIAL O(n^2)')) {
    complexity = 'POLYNOMIAL O(n^2)';
  }

  let deduction = 0;
  for (const f of deduped) deduction += SEVERITY_WEIGHT[f.severity] ?? 2;
  const score = Math.max(0, 100 - deduction);
  const grade =
    score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';

  const safeRewrite = suggestSafeRewrite(pattern, deduped);

  return {
    pattern,
    flags,
    complexity,
    score,
    grade,
    pumpChar,
    summary: {
      critical: deduped.filter((f) => f.severity === 'critical').length,
      high: deduped.filter((f) => f.severity === 'high').length,
      medium: deduped.filter((f) => f.severity === 'medium').length,
      info: deduped.filter((f) => f.severity === 'info').length,
      total: deduped.length,
    },
    findings: deduped,
    safeRewrite,
    ast,
  };
}

function suggestSafeRewrite(pattern, findings) {
  let out = pattern;
  const ids = new Set(findings.map((f) => f.ruleId));

  if (ids.has('REDOS001')) {
    // Collapse common (X+)+ / (X+)* -> X+
    out = out.replace(/\(([^()|]+?)[+*]\)[+*]/g, '$1+');
  }
  if (ids.has('REDOS003')) {
    out = out.replace(/\.\*\.\*=/g, '[^=]*=');
    out = out.replace(/\\s\+\.\*\\s\+/g, '\\s+\\S.*\\S\\s+');
  }
  if (ids.has('REG001')) {
    out = out.replace(/(?<!\\)\.(com|org|net|io|dev|gov|edu|cn)\b/gi, '\\.$1');
  }
  if (out === pattern && (ids.has('REDOS001') || ids.has('REDOS002') || ids.has('REDOS003') || ids.has('REDOS004') || ids.has('REDOS005'))) {
    return `// Enforce input length cap & linear non-overlapping pattern (e.g. RE2 / negated classes)\nif (input.length > 256) throw new Error('Input exceeds safe regex bound');`;
  }
  return out;
}
