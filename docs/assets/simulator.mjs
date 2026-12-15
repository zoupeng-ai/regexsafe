/**
 * RegexSafe — Bounded Step-Capped Backtracking NFA Simulator & Evil Witness Synthesizer
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node & browser).
 * NEVER hangs Node or the browser: every NFA state transition increments a hard step counter capped at `maxSteps`.
 */

import {
  analyzeRegex,
  charSetHas,
  pickSampleChar,
  matchedCharSet,
} from './analyzer.mjs';

function isWordChar(ch) {
  if (!ch) return false;
  return /[A-Za-z0-9_]/.test(ch);
}

/**
 * Instrumented backtracking NFA matcher directly over RegexSafe AST.
 * Hard-capped at `maxSteps` so catastrophic exponential regexes abort cleanly in milliseconds.
 */
export function runStepCappedMatch(ast, input, options = {}) {
  const maxSteps = Math.max(100, Math.floor(Number(options.maxSteps ?? 50_000)));
  const str = String(input ?? '');
  const flags = String(options.flags ?? '');
  const ignoreCase = flags.includes('i');

  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  let steps = 0;
  let capped = false;

  function charMatchesNode(node, ch) {
    if (ch === undefined) return false;
    const code = ch.charCodeAt(0);
    if (node.type === 'Literal') {
      if (ignoreCase) return ch.toLowerCase() === node.char.toLowerCase();
      return ch === node.char;
    }
    if (node.type === 'Dot') {
      return flags.includes('s') ? true : ch !== '\n' && ch !== '\r';
    }
    if (node.type === 'CharClass' || node.type === 'Escape') {
      if (code < 128) {
        if (charSetHas(node.charSet, code)) return true;
        if (ignoreCase) {
          const alt = ch.toLowerCase() === ch ? ch.toUpperCase() : ch.toLowerCase();
          return charSetHas(node.charSet, alt.charCodeAt(0));
        }
        return false;
      }
      // Non-ASCII fallback for negated classes / \S / \W / \D
      if (node.type === 'CharClass') return Boolean(node.negated);
      return node.kind === 'D' || node.kind === 'W' || node.kind === 'S';
    }
    return false;
  }

  function matchNode(node, pos, captures, cont) {
    steps += 1;
    if (steps >= maxSteps) {
      capped = true;
      return false;
    }
    if (!node) return cont(pos, captures);

    switch (node.type) {
      case 'Literal':
      case 'Dot':
      case 'CharClass':
      case 'Escape': {
        if (pos < str.length && charMatchesNode(node, str[pos])) {
          return cont(pos + 1, captures);
        }
        return false;
      }

      case 'Anchor': {
        if (node.value === '^') {
          const ok = pos === 0 || (flags.includes('m') && str[pos - 1] === '\n');
          return ok ? cont(pos, captures) : false;
        }
        if (node.value === '$') {
          const ok = pos === str.length || (flags.includes('m') && str[pos] === '\n');
          return ok ? cont(pos, captures) : false;
        }
        if (node.value === '\\b' || node.value === '\\B') {
          const leftW = isWordChar(str[pos - 1]);
          const rightW = isWordChar(str[pos]);
          const isBoundary = leftW !== rightW;
          const ok = node.value === '\\b' ? isBoundary : !isBoundary;
          return ok ? cont(pos, captures) : false;
        }
        return cont(pos, captures);
      }

      case 'Backref': {
        const val = captures[node.index];
        if (val === undefined) return cont(pos, captures);
        const slice = str.slice(pos, pos + val.length);
        const ok = ignoreCase ? slice.toLowerCase() === val.toLowerCase() : slice === val;
        return ok ? cont(pos + val.length, captures) : false;
      }

      case 'Seq': {
        const items = node.items;
        function stepSeq(idx, curPos, curCaps) {
          if (idx >= items.length) return cont(curPos, curCaps);
          return matchNode(items[idx], curPos, curCaps, (nextPos, nextCaps) =>
            stepSeq(idx + 1, nextPos, nextCaps)
          );
        }
        return stepSeq(0, pos, captures);
      }

      case 'Alt': {
        for (const branch of node.branches) {
          if (capped) return false;
          if (matchNode(branch, pos, captures, cont)) return true;
        }
        return false;
      }

      case 'Group': {
        if (node.kind === 'lookahead' || node.kind === 'neg_lookahead') {
          const subMatched = matchNode(node.body, pos, captures, () => true);
          if (capped) return false;
          const ok = node.kind === 'lookahead' ? subMatched : !subMatched;
          return ok ? cont(pos, captures) : false;
        }
        if (node.kind === 'lookbehind' || node.kind === 'neg_lookbehind') {
          return cont(pos, captures);
        }
        if (!node.capturing) {
          return matchNode(node.body, pos, captures, cont);
        }
        const startPos = pos;
        return matchNode(node.body, pos, captures, (endPos, nextCaps) => {
          const updated = { ...nextCaps, [node.index]: str.slice(startPos, endPos) };
          return cont(endPos, updated);
        });
      }

      case 'Quant': {
        const { child, min, max, lazy } = node;

        function repeat(count, curPos, curCaps) {
          if (capped) return false;
          if (count >= max) {
            return cont(curPos, curCaps);
          }

          if (lazy) {
            if (count >= min) {
              if (cont(curPos, curCaps)) return true;
              if (capped) return false;
            }
            return matchNode(child, curPos, curCaps, (nextPos, nextCaps) => {
              if (nextPos === curPos && count >= min) return false; // zero-width loop guard
              return repeat(count + 1, nextPos, nextCaps);
            });
          }

          // Greedy: try matching one more repetition first, backtrack to continuation on failure
          const matchedMore = matchNode(child, curPos, curCaps, (nextPos, nextCaps) => {
            if (nextPos === curPos && count >= min) return false; // zero-width loop guard
            return repeat(count + 1, nextPos, nextCaps);
          });
          if (matchedMore) return true;
          if (capped) return false;
          if (count >= min) {
            return cont(curPos, curCaps);
          }
          return false;
        }

        return repeat(0, pos, captures);
      }

      default:
        return cont(pos, captures);
    }
  }

  // Standard search semantics: if anchored with ^ at top-level, only try startPos=0; else scan start positions
  const anchoredStart =
    ast?.type === 'Anchor' && ast.value === '^'
      ? true
      : ast?.type === 'Seq' && ast.items[0]?.type === 'Anchor' && ast.items[0].value === '^';

  const maxStart = anchoredStart ? 0 : str.length;
  let matched = false;
  for (let start = 0; start <= maxStart; start += 1) {
    if (capped) break;
    if (matchNode(ast, start, {}, () => true)) {
      matched = true;
      break;
    }
  }

  const elapsedMs = Number(
    ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0).toFixed(3)
  );

  return {
    matched,
    steps,
    capped,
    maxSteps,
    elapsedMs,
  };
}

/**
 * Synthesize an evil failing witness string of length ~n + suffix tailored to the regex AST.
 */
export function synthesizeWitness(pattern, analysis, n = 16) {
  const pump = analysis?.pumpChar || pickSampleChar(matchedCharSet(analysis?.ast));
  // Pick a mismatch suffix that will fail common trailing anchors/tokens
  let suffix = '!';
  if (pump === '!') suffix = '\x07';
  if (pattern.includes('@') && !pattern.startsWith('@')) {
    suffix = '!'; // fails before '@' or after '@'
  } else if (pattern.includes('=')) {
    suffix = '!'; // fails '=' match after polynomial `.*.*`
  }
  return {
    pumpChar: pump,
    suffix,
    witness: pump.repeat(n) + suffix,
    display: `"${pump}".repeat(${n}) + "${suffix}"`,
  };
}

/**
 * Empirically measure backtracking step counts across increasing input sizes safely under `maxSteps`.
 */
export function simulateRedosCurve(rawPattern, options = {}) {
  const sizes = options.sizes ?? [4, 8, 12, 16, 20];
  const maxSteps = Math.max(500, Math.floor(Number(options.maxSteps ?? 50_000)));
  const analysis = options.analysis ?? analyzeRegex(rawPattern);

  const points = [];
  for (const n of sizes) {
    const { witness } = synthesizeWitness(analysis.pattern, analysis, n);
    const run = runStepCappedMatch(analysis.ast, witness, {
      maxSteps,
      flags: analysis.flags,
    });
    points.push({
      n,
      inputLen: witness.length,
      steps: run.steps,
      capped: run.capped,
      matched: run.matched,
      elapsedMs: run.elapsedMs,
    });
  }

  const anyCapped = points.some((p) => p.capped);
  const first = points[0];
  const last = points[points.length - 1];
  const growthRatio = first && first.steps > 0 ? Number((last.steps / first.steps).toFixed(2)) : 1;

  let empiricalClass = 'LINEAR';
  if (anyCapped || growthRatio >= 80) {
    empiricalClass = 'EXPONENTIAL';
  } else if (growthRatio >= 7 || (last && last.steps > last.inputLen * 6)) {
    empiricalClass = 'POLYNOMIAL';
  }

  const sampleWitness = synthesizeWitness(analysis.pattern, analysis, sizes[sizes.length - 1]);

  return {
    pattern: analysis.pattern,
    maxSteps,
    empiricalClass,
    anyCapped,
    growthRatio,
    peakSteps: Math.max(...points.map((p) => p.steps)),
    witnessPreview: sampleWitness.display,
    points,
  };
}
