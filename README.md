# 正则错误语义审计与修复工具 (regex_audit)

针对老旧 PHP 教务/选课系统中"正则黑名单 + `preg_*` 失败即放行"这一类漏洞的
静态审计与自动修复工具。

## 背景：为什么这是漏洞

老代码普遍写成"命中黑名单就拦截"：

```php
if (preg_match($blacklist, $input)) { http_403(); }
return $input; // 没命中就放行
```

但 `preg_*` 系列在**运行时错误**时返回的是假值，而不是"没命中"：

| 函数 | 运行时错误返回 | 被误读为 |
|------|----------------|----------|
| `preg_match` / `preg_match_all` | `false` | 0（没命中）→ 放行 |
| `preg_replace` / `preg_replace_callback` / `preg_filter` | `null` | 无需替换 → 原样入库 |
| `preg_split` | `false` | （常被弱判断吞掉） |

触发运行时错误的途径，也是本工具重点处理的三类：

1. **回溯/递归上限**：精心构造的超长输入让回溯次数超过
   `pcre.backtrack_limit`，匹配直接失败。
2. **JIT 栈耗尽**：开启 JIT 与关闭 JIT 的失败阈值**不同**，错误码也不同
   （JIT 给 `PREG_JIT_STACKLIMIT_ERROR`，解释器给
   `PREG_BACKTRACK_LIMIT_ERROR` / `PREG_INTERNAL_ERROR`）。单一固定阈值
   无法覆盖两种引擎。
3. **非法 UTF-8 + `/u` 修饰符**：遇到非法字节序列直接返回 `false` +
   `PREG_BAD_UTF8_ERROR`。

`bin/pcre_probe.php` 会在当前机器上实测并打印这些阈值与错误码。

## 目录结构

```
bin/
  regex_audit.php    CLI 入口：audit（只审计）/ fix（审计并改写）
  pcre_probe.php     PCRE 失败语义实测探针
runtime/
  regex_guard.php    注入目标系统的运行时（PHP 5.6+ 兼容，独立可部署）
src/
  Tokens.php         跨 PHP 版本 token 常量兼容层
  TokenStream.php    带绝对字节偏移的词法流
  ExprParser.php     容错递归下降表达式解析器（最小 AST）
  Analyzer.php       函数帧内数据流分析、调用点分类、策略选择
  Rewriter.php       基于字节偏移的最小侵入改写
  AnalyzerConfig.php 策略/路径/排除规则配置
  FileCollector.php  递归源码发现
  Reporter.php       文本 + JSON 报告
samples/             模拟老教务系统的脆弱样本（含各类正反例）
tests/               单元测试、运行时测试、端到端测试与统一运行器
```

## 使用

### 1. 审计（只读，不改代码）

```bash
php bin/regex_audit.php audit /path/to/project --json=report.json
```

退出码：`0` 无漏洞，`1` 发现漏洞，`2` 用法/环境错误。

### 2. 先看会改什么

```bash
php bin/regex_audit.php fix /path/to/project --dry-run
```

### 3. 实际修复

```bash
php bin/regex_audit.php fix /path/to/project \
  --runtime-path=path/from/each/file/to/regex_guard.php
```

- 每个被改写的文件先备份为 `*.bak`；
- 改写后自动 `php -l` 校验并对新文件重新审计；
- 命名空间文件使用全局限定 `\RegexGuard::`，`require_once` 插入位置
  遵循 PHP 命名空间声明规则；无法安全插入时改为提示走 autoload。

### 常用选项

| 选项 | 作用 |
|------|------|
| `--json=FILE` | 输出机器可读报告 |
| `--dry-run` | 只展示改写计划 |
| `--runtime-path=REL` | 注入的 require 相对路径 |
| `--require-style=comment` | 不写 require，仅留 autoload 提示注释 |
| `--policy=deny,longtext` | 只改写指定策略的调用点 |
| `--longtext-pattern=REGEX` | 追加 LONGTEXT 字段识别规则 |
| `--exclude=dir,...` | 追加排除目录 |
| `--no-lint` | 跳过改写后的 `php -l` |

## 修复策略：默认拒绝 + 长文本挽救

每个调用点按其主题（subject）选择策略：

### POLICY_DENY（默认，fail-closed）

调用 `RegexGuard::*`，任何 PCRE 错误都抛 `RegexGuardException`，携带
`PREG_*` 错误码、输入长度、JIT/回溯配置，杜绝"假值当未命中"。

### POLICY_LONGTEXT（选课备注、留言、说明等自由长文本）

为避免**正常的长备注被长度误拒**，按顺序做三次挽救，全部失败才拒绝：

1. **关 JIT + 提高回溯预算**：用 `(*NO_JIT)` 动词重跑（规避 JIT 与
   解释器阈值差异），保留正则的精确语义；
2. **UTF-8 清洗**：非法字节替换为 U+FFFD 后重跑（处理 `/u` 非法输入）；
3. **线性兜底**：纯字符串 `stristr`/`strpbrk` 检查（零回溯），命中控制
   字符或配置的字面攻击特征则拒绝，否则放行。

字段识别基于 subject 变量名/键名与文件路径的可配置规则（中英文关键词，
如 `remark/memo/comment/note/description/备注/留言/...`），可用
`--longtext-pattern` 增补。

## 静态分析能力

- **六个目标函数全覆盖**：`preg_match`、`preg_match_all`、`preg_replace`、
  `preg_replace_callback`、`preg_filter`、`preg_split`。
- **数据流追踪**：返回值经**变量赋值、三元表达式、`?:`/`??`、布尔链、
  `=== false`/`== null` 比较、return** 后才被判断的写法都能追到消费点。
- **安全判定**：帧内出现 `preg_last_error()` 显式检查的标为 `guarded`，
  已走 `RegexGuard` 的标为 `already_wrapped`，均不重复改写。
- **误报抑制**：同名方法调用（`$this->preg_match`）、命名空间内同名函数、
  变量函数调用、非目标函数均不报告；命名空间内定义了同名函数时连
  `\preg_match` 全局限定调用也保留人工复核。
- **元数据**：识别 `/u` 修饰符、动态 pattern、推荐策略与原因、字节偏移区间。

## 测试

```bash
php tests/run_tests.php
```

三层：分析器单元测试、运行时单元测试（含 JIT/解释器阈值断言）、
端到端改写测试（在 `/tmp` 隔离副本上进行，不污染样本）。

## 设计取舍

- 运行时 `regex_guard.php` 保持 **PHP 5.6 语法**，可单独扔进老系统；
  审计/改写工具本身需要 PHP 7.4+。
- 分析器基于 `token_get_all` 词法 + 自研容错解析，**不依赖** nikic/PHP-AST
  扩展，能在现代 CLI 上解析语法老旧的代码。
- 改写只做等价的包装与可选参数补齐（引用参数用一次性变量占位），不改变
  原有判断结构，便于 code review 与回滚（保留 `.bak`）。
