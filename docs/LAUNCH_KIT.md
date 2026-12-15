# RegexSafe — Launch & Distribution Kit

## Positioning

**RegexSafe** is a 100% offline, zero-upload ReDoS (Regular Expression Denial of Service) auditor combining a genuine **recursive-descent Regex AST static analyzer** with a **step-capped backtracking NFA witness simulator (`maxSteps = 50,000`)** and a JS/TS/Python codebase scanner (MIT, 0 npm deps, 0 CDNs).

## Ready-to-Use Short Copy (EN)

> **RegexSafe** — Zero-upload AST ReDoS auditor & step-capped NFA witness simulator (MIT, 0 npm deps, 0 CDNs).
> Detects `REDOS001–005` (nested quantifiers `(a+)+`, overlapping alternation `(a|aa)+`, adjacent overlapping wildcards `.*.*=`, quantified backreferences, unanchored wildcards) + `REG001`, automatically synthesizes failing attack witnesses, measures empirical backtracking step blowup safely under a 50,000-step cap without ever hanging Node or the browser, and scans JS/TS/Python codebases with `exit 2` CI gating.

## Ready-to-Use Short Copy (ZH — V2EX / 掘金 / 即刻)

> 开源了一个 100% 本地离线、零依赖的 ReDoS 正则灾难性回溯审计与步数封顶 NFA 仿真工具 **RegexSafe**（MIT，零 npm 依赖，零外部 CDN）：
> - 内置递归下降正则 AST 解析器与 128 位字符集位图，精准识别嵌套量词 `(a+)+`、重叠分支 `(a|aa)+`、相邻重叠通配符 `.*.*=`、量词反向引用等 `O(2^n)` / `O(n^2)` 回溯炸弹；
> - 自动合成攻击见证字符串并在 50,000 步硬上限的 NFA 仿真器中绘制步数增长曲线（毫秒级出结果、绝不卡死）；
> - 支持批量扫描 JS/TS/Python 源码（`file:line` 精确定位）与 `--fail-on high` 触发 `exit 2` 门禁。
