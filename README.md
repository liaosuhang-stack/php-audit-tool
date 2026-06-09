# PHP 危险函数调用链追踪工具

> 基于正则 + 污点传播的 PHP 代码审计辅助工具

---

## 功能特性

### Phase 1：基础版（正则匹配）
- 识别外部输入源（$_GET, $_POST 等）
- 识别危险函数调用（eval, system 等）
- 简单的变量赋值追踪

### Phase 2：污点传播
- 变量赋值链追踪
- 多级污点传播
- 字符串拼接分析

### Phase 3：净化规则库
- 识别过滤函数（intval, htmlspecialchars 等）
- 风险等级评估
- 绕过提示

---

## 使用方法

```bash
# 分析单个文件
python phpscanner.py target.php

# 分析整个目录
python phpscanner.py /path/to/php/project/

# 显示详细信息
python phpscanner.py target.php --verbose

# 显示代码上下文（显示漏洞代码周围的代码）
python phpscanner.py target.php --context

# 生成完整报告
python phpscanner.py target.php --report

# 输出 JSON 格式
python phpscanner.py target.php --json

# 组合使用
python phpscanner.py target.php --verbose --context
```

---

## 输出示例

```
[高危] eval($cmd)
  文件: /var/www/html/shell.php:15
  变量: $cmd
  来源: $_POST['cmd']
  调用链: $_POST['cmd'] → $cmd → eval()

[中危] system($filtered_cmd)
  文件: /var/www/html/exec.php:20
  变量: $filtered_cmd
  来源: $_GET['ip'] → htmlspecialchars() → $filtered_cmd
  注意: htmlspecialchars 不阻止命令执行
```

---

## 目录结构

```
PHP审计工具/
├── README.md              ← 本文件
├── 使用说明.md            ← 详细使用文档
├── phpscanner.py          ← 主程序入口
├── core/
│   ├── __init__.py
│   ├── scanner.py         ← Phase 1: 基础正则扫描
│   ├── taint.py           ← Phase 2: 污点传播引擎
│   └── rules.py           ← Phase 3: 净化规则库
├── utils/
│   ├── __init__.py
│   └── helpers.py         ← 工具函数（文件读取、上下文提取、报告生成等）
└── tests/
    └── test.php           ← 测试用的 PHP 文件
```

## 工具函数 (utils/helpers.py)

| 函数 | 功能 |
|------|------|
| `get_php_files()` | 获取目录中所有 PHP 文件，自动跳过 vendor 等目录 |
| `read_file_safe()` | 安全读取文件，自动处理多种编码 |
| `extract_line_context()` | 提取代码行的上下文（前后 3 行） |
| `format_chain()` | 格式化调用链显示 |
| `calculate_risk_score()` | 计算总体风险分数 |
| `generate_report_text()` | 生成完整的文本格式报告 |

---

## 开发日志

- [x] Phase 1: 基础正则匹配
- [x] Phase 2: 污点传播
- [x] Phase 3: 净化规则库
- [ ] Phase 4: 面向对象支持
- [ ] Phase 5: 控制流分析
