# preg-error-audit

一个用 PHP 编写的 PCRE 错误语义审计与自动修复工具，针对老教务/选课系统中常见的正则黑名单写法：

```php
if (preg_match($blacklist, $input)) {
    reject($input);
}
```

当输入触发 `pcre.backtrack_limit`、JIT 栈限制、递归限制，或 `/u` 模式遇到非法 UTF-8 时，PCRE 函数会返回错误哨兵：

- `preg_match*()`、`preg_split()`、`preg_grep()`：返回 `false`
- `preg_replace*()`、`preg_filter()`：返回 `null`

旧代码把 `false` / `null` 与“没有命中”混为一谈，错误返回就可能绕过黑名单。

本工具会追踪直接判断、变量传递、三元表达式、布尔运算、`empty()`、松散/严格比较等路径，自动插入显式的：

```php
\preg_last_error() !== \PREG_NO_ERROR
```

检查，并默认拒绝请求。

---

## 安装

```bash
composer install
```

要求 PHP 8.1+；工具使用 `nikic/php-parser` 做 AST 分析和安全的源码定位。生成的守卫代码兼容 PHP 7/8 运行时语法。

## 快速使用

审计一个目录：

```bash
bin/preg-audit audit /path/to/jwxt --fail-on=high
```

文本报告示例：

```text
preg-error-audit: 10 finding(s)

tests/fixtures/semantic_shapes.php
  HIGH ...:31  preg_match() can return false on PCRE error...
    judgment at line 32 (truthiness)
    trace: preg_match() -> $hit -> ternary result -> $verdict -> ...
```

自动修复：

```bash
# 直接写回，默认生成 exit/400 拒绝逻辑
bin/preg-audit fix /path/to/jwxt

# 先看会改什么，不写文件
bin/preg-audit fix /path/to/jwxt --dry-run

# 类库或测试中改成抛异常
bin/preg-audit fix src --deny=throw

# JSON / SARIF
bin/preg-audit audit app --json --output=preg-audit.json
bin/preg-audit audit app --sarif --output=preg-audit.sarif
```

CI 中可使用：

```bash
bin/preg-audit audit app --fail-on=high --json
```

退出码：

- `0`：没有达到阈值的问题；修复后也没有剩余 high 问题
- `1`：发现达到 `--fail-on` 阈值的问题，或修复后仍有 high 问题
- `2`：参数错误、没有 PHP 文件或 PHP 解析错误

---

## 能找出的写法

| 函数 | 错误返回 | 示例风险 |
|---|---:|---|
| `preg_match()` | `false` | `if (preg_match(...)) { block }` |
| `preg_match_all()` | `false` | `if (preg_match_all(...) == 0) allow()` |
| `preg_split()` | `false` | `if (!$parts) ...` |
| `preg_grep()` | `false` | 错误被当成空结果 |
| `preg_replace()` | `null` | `$x = preg_replace(...); if ($x == null) ...` |
| `preg_replace_callback()` | `null` | `if (!$clean) ...` |
| `preg_replace_callback_array()` | `null` | 返回值继续入库/输出 |
| `preg_filter()` | `null` | 错误被当成无替换结果 |

支持追踪：

```php
// 变量传递
$hit = preg_match($pattern, $remark);
$first = $hit;

// 三元表达式把错误和 0 一起映射成 pass
$verdict = $first ? 'block' : 'pass';

// 最后才判断派生值
if ($verdict === 'block') {
    block();
}
```

报告会给出类似链路：

```text
preg_match() -> $hit -> $first -> ternary result -> $verdict -> comparison ...
```

也覆盖：

- `!preg_match(...)`、`&&` / `||`
- `empty($match)`
- `== false`、`!= null`、`== 0`
- `=== 0`、`=== 1`、`!== 1` 等没有错误分支的结果比较
- `(bool)`、`(int)`、字符串转换
- `??` 捕获 `null` 但没有检查 `preg_last_error()`
- 返回值或输出流中未检查的 PCRE 结果
- `use function preg_match as pm` 别名
- 自定义终止/拒绝函数：`--deny-functions=deny_input,abort`

已经正确写出以下守卫且分支会 `throw`、`return`、`exit`/`die` 或调用配置的拒绝函数时，不会误报：

```php
$hit = preg_match($pattern, $input);
if ($hit === false || preg_last_error() !== PREG_NO_ERROR) {
    throw new RuntimeException('invalid input');
}
```

---

## 自动改写成什么

### 变量赋值：在使用前插入守卫

原代码：

```php
$hit = preg_match('/drop\s+table/i', $remark);
$verdict = $hit ? 'block' : 'pass';
```

使用 `--deny=throw` 修复后：

```php
$hit = preg_match('/drop\s+table/i', $remark);
if (\preg_last_error() !== \PREG_NO_ERROR || $hit === false) {
    throw new \RuntimeException('PCRE safety check failed, code=' . \preg_last_error(), \preg_last_error());
}
$verdict = $hit ? 'block' : 'pass';
```

默认 `--deny=exit` 会生成 Web 场景的默认拒绝：

```php
if (\preg_last_error() !== \PREG_NO_ERROR || $hit === false) {
    \error_log('PCRE safety check failed, preg_last_error=' . \preg_last_error());
    if (!\headers_sent()) {
        \http_response_code(400);
        \header('Content-Type: text/plain; charset=UTF-8');
    }
    echo "Request rejected: invalid input\n";
    exit(1);
}
```

### 直接出现在 `if` 中：提升为临时变量

```php
if (preg_match('/union\s+select/i', $input)) {
    block();
}
```

会变成：

```php
$__pregAudit1 = preg_match('/union\s+select/i', $input);
if (\preg_last_error() !== \PREG_NO_ERROR || $__pregAudit1 === false) {
    // 默认拒绝
}
if ($__pregAudit1) {
    block();
}
```

### 循环条件、短输出模板等位置：表达式守卫

对于不适合把语句提升到前面的位置，例如 `for (...)` 条件或 `<?= preg_replace(...) ?>`，会改写为保持求值位置和顺序的立即调用表达式：

```php
<?= (static function ($__pregAuditR) {
    if (\preg_last_error() !== \PREG_NO_ERROR || $__pregAuditR === null) {
        throw new \RuntimeException(...);
    }
    return $__pregAuditR;
})(preg_replace('/y/', 'z', $x)) ?>
```

修复过程是逐点、多轮重新解析的；重复执行不会继续添加守卫。

---

## JIT、回溯阈值和非法 UTF-8

工具**不根据输入长度判断安全性**，也不硬编码某个回溯次数。是否发生错误一律以 `preg_last_error()` 为准，因此可以覆盖：

| 错误码 | 常量 | 含义 |
|---:|---|---|
| 1 | `PREG_INTERNAL_ERROR` | PCRE 内部错误 |
| 2 | `PREG_BACKTRACK_LIMIT_ERROR` | 超过 `pcre.backtrack_limit` |
| 3 | `PREG_RECURSION_LIMIT_ERROR` | 超过递归限制 |
| 4 | `PREG_BAD_UTF8_ERROR` | `/u` 模式遇到非法 UTF-8 |
| 5 | `PREG_BAD_UTF8_OFFSET_ERROR` | UTF-8 偏移错误 |
| 6 | `PREG_JIT_STACKLIMIT_ERROR` | PCRE JIT 栈限制 |

开启和关闭 JIT 时，触发失败的输入长度/回溯量可能不同；JIT 下还可能返回 `PREG_JIT_STACKLIMIT_ERROR`，而不是传统的 `PREG_BACKTRACK_LIMIT_ERROR`。只判断 `=== false` 或测试某个固定长度都不可靠。

可以用 probe 子命令在两种 JIT 配置下观察同一个正则和输入：

```bash
bin/preg-audit probe --jit=both --json '/x/u' bad-utf8.bin
```

输出会包含：

```json
[
  {
    "jit": "disable",
    "error_code": 4,
    "error_name": "PREG_BAD_UTF8_ERROR"
  },
  {
    "jit": "tracing",
    "error_code": 4,
    "error_name": "PREG_BAD_UTF8_ERROR"
  }
]
```

也可以对回溯 payload 使用：

```bash
bin/preg-audit probe --fn=preg_match --jit=both '/^(a+)+$/' payload.txt
```

---

## 正常的长选课备注不会被误拒

“长”本身不是错误。修复后只有在 `preg_last_error() !== PREG_NO_ERROR` 或返回值仍是对应错误哨兵时才拒绝；正则成功返回 `0`（没有命中）会继续走原来的放行路径。

测试套件包含约 **107,500 个中文字符**的正常选课备注，并分别在以下配置下验证：

- `opcache.jit=disable`
- `opcache.jit=tracing` + `opcache.jit_buffer_size=64M`

两种模式下都要求正常长备注返回 `accepted`；非法 UTF-8 和调低 `pcre.backtrack_limit` 后构造出的回溯错误则必须被拒绝。

运行完整测试：

```bash
composer test
# 或
php tests/run.php
```

测试覆盖：

1. 十类变量/三元/比较/替换/分割写法的静态发现
2. 正确守卫不误报
3. 临时目录自动修复、`php -l`、JSON 报告
4. 二次审计零问题、二次修复无改动
5. JIT 关闭/开启下长中文备注放行
6. 非法 UTF-8 默认拒绝
7. 回溯限制错误默认拒绝
8. probe 正确识别 `PREG_BAD_UTF8_ERROR`

---

## 编程接口

```php
use PregAudit\PregErrorAuditor;
use PregAudit\DenyPolicy;

$auditor = new PregErrorAuditor();

$result = $auditor->auditSource($phpSource);
foreach ($result['findings'] as $finding) {
    echo $finding->line, ': ', $finding->message, PHP_EOL;
    print_r($finding->trace);
}

$fixed = $auditor->fixSource($phpSource, [
    'deny' => new DenyPolicy(DenyPolicy::THROW),
]);

echo $fixed['source'];
```

文件接口：

```php
$result = $auditor->fixFile('/path/to/file.php', [
    'deny_mode' => DenyPolicy::EXIT,
    'dry_run' => false,
]);
```

---

## 目录结构

```text
bin/preg-audit              CLI：audit / fix / probe / help
bin/preg-audit-probe        JIT off/on PCRE 错误码探测器
src/Analyzer.php            作用域、变量和三元表达式数据流分析
src/Fixer.php               基于 AST 位置的外科手术式源码改写
src/PcreCatalog.php         PCRE 函数及 false/null 哨兵元数据
src/PregErrorAuditor.php    编程 API 门面
src/Application.php         CLI、JSON/SARIF 报告
tests/fixtures/             漏洞形态和正确守卫样例
tests/run.php               无外部测试框架依赖的集成测试
examples/legacy/jwxt.php    老教务/选课系统最小示例
```

## 限制

- 这是静态语义审计，不执行目标应用；跨函数、跨文件的过程间污点追踪目前较保守。未知包装函数会传播参数中的 PCRE 依赖。
- 不自动证明正则没有 ReDoS；`probe` 可辅助验证具体 pattern/input 在 JIT 两种模式下的错误码。
- 对属性、数组元素的复杂写入只做有限追踪；简单变量、数组根变量、三元和常见分支是主要支持目标。
- 如果正则本身会对正常长文本触发回溯/JIT 限制，fail-closed 守卫仍会拒绝该输入。此时应同时简化正则或提高/调整 PCRE 限制；本工具保证的是“错误不会被静默当成无命中”，而不是让病态正则无限消耗 CPU。
