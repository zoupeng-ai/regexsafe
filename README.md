# RegexSafe

**Zero-Upload AST-Based ReDoS Catastrophic-Backtracking Auditor, Step-Capped NFA Witness Simulator & Codebase Scanner**

- **Zero External npm Runtime Dependencies** (pure Node.js 20+ ESM)
- **Zero External CDNs / Zero Network Uploads** (`docs/index.html` runs 100% browser-local)
- **Real Recursive-Descent Regex AST + 128-bit ASCII Charset Bitsets** (`REDOS001–REDOS005` + `REG001`)
- **Step-Capped Backtracking NFA Witness Simulator (`maxSteps = 50,000`)** — proves `EXPONENTIAL` / `POLYNOMIAL` blowup safely in milliseconds without ever hanging!
- **JS/TS/Python Codebase Scanner & Fail-Closed CI Gate (`exit code 2`)**

## Rule Catalog

| Rule | Severity | Complexity | Pattern Class |
| :--- | :---: | :--- | :--- |
| `REDOS001` | Critical | `EXPONENTIAL O(2^n)` | Nested Quantifiers (Star Height >= 2): `(a+)+`, `([a-zA-Z]+)*`, `(a{1,5})+` |
| `REDOS002` | Critical | `EXPONENTIAL O(2^n)` | Overlapping Alternation Under Repetition: `(a\|a)+`, `(a\|ab)+`, `([a-z]\|\w)+` |
| `REDOS003` | High | `POLYNOMIAL O(n^2)` | Adjacent Overlapping Quantifiers: `.*.*=.*`, `\s+.*\s+`, `a+a+` |
| `REDOS004` | High | `EXPONENTIAL O(2^n)` | Backreference Inside Quantified Group / Quantified Backreference: `(a+)\1+` |
| `REDOS005` | Medium | `POLYNOMIAL O(n^2)` | Unanchored Leading/Trailing Wildcard (`.*foo.*`) |
| `REG001` | Info | `LINEAR O(n)` | Unescaped domain dot (`example.com`) or duplicate chars in `[...]` |

## Quick Start

```bash
# Run built-in empirical step-capped NFA witness demo
npm run demo

# Audit a single regex pattern
node bin/regexsafe.mjs check '^(a+)+$' --md

# Scan a JS/TS/Python codebase (exits 2 if High/Critical ReDoS found)
node bin/regexsafe.mjs scan src/ --fail-on high --json

# Run automated test suite
npm run sync-docs && npm test
```

## License

MIT — see [LICENSE](./LICENSE).
