#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PHP 危险函数调用链追踪工具
基于正则 + 污点传播的 PHP 代码审计辅助工具

用法:
    python phpscanner.py <target> [--verbose] [--json] [--context] [--report]
"""

import sys
import os
import argparse
import json
import io

# 设置标准输出编码为 UTF-8（解决 Windows 控制台编码问题）
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

from core.scanner import Scanner
from core.taint import TaintAnalyzer
from core.rules import RulesEngine
from utils.helpers import (
    get_php_files,
    read_file_safe,
    extract_line_context,
    format_chain,
    calculate_risk_score,
    generate_report_text
)

def banner():
    print("""
╔══════════════════════════════════════════════════════════════╗
║           PHP 危险函数调用链追踪工具 v1.0                    ║
║           PHP Dangerous Function Call Chain Tracer           ║
╚══════════════════════════════════════════════════════════════╝
    """)

def analyze_file(filepath, verbose=False, show_context=False):
    """分析单个 PHP 文件"""
    if not os.path.exists(filepath):
        print(f"[错误] 文件不存在: {filepath}")
        return []

    if not filepath.endswith('.php'):
        print(f"[警告] 非 PHP 文件: {filepath}")
        return []

    print(f"\n{'='*60}")
    print(f"分析文件: {filepath}")
    print(f"{'='*60}")

    # 使用 helpers 中的安全读取函数
    code = read_file_safe(filepath)
    if code.startswith("Error"):
        print(f"[错误] 无法读取文件: {code}")
        return []

    # Phase 1: 基础扫描
    scanner = Scanner()
    basic_findings = scanner.scan(filepath, code)

    # Phase 2: 污点传播分析
    taint = TaintAnalyzer()
    taint_results = taint.analyze(filepath, code)

    # Phase 3: 规则引擎评估
    rules = RulesEngine()
    final_results = rules.evaluate(filepath, code, taint_results)

    # 合并结果
    all_findings = basic_findings + final_results

    # 如果需要显示上下文，为每个 finding 添加上下文信息
    if show_context:
        for finding in all_findings:
            if 'line' in finding:
                finding['context'] = extract_line_context(code, finding['line'])

    if verbose:
        print(f"\n[Phase 1] 基础扫描发现: {len(basic_findings)} 个")
        print(f"[Phase 2] 污点传播发现: {len(taint_results)} 个")
        print(f"[Phase 3] 规则引擎评估: {len(final_results)} 个")

    return all_findings

def analyze_directory(dirpath, verbose=False, show_context=False):
    """递归分析目录中的所有 PHP 文件"""
    all_findings = []

    # 使用 helpers 中的 get_php_files 函数
    php_files = get_php_files(dirpath)

    print(f"\n[扫描] 找到 {len(php_files)} 个 PHP 文件")

    for filepath in php_files:
        findings = analyze_file(filepath, verbose, show_context)
        all_findings.extend(findings)

    return all_findings

def print_report(findings, verbose=False, show_context=False):
    """打印分析报告"""
    if not findings:
        print("\n[结果] 未发现安全问题")
        return

    # 使用 helpers 中的风险分数计算
    risk_score = calculate_risk_score(findings)

    # 按风险等级分类
    high = [f for f in findings if f.get('risk') == 'high']
    medium = [f for f in findings if f.get('risk') == 'medium']
    low = [f for f in findings if f.get('risk') == 'low']
    info = [f for f in findings if f.get('risk') == 'info']

    print(f"\n{'='*60}")
    print("分析报告")
    print(f"{'='*60}")
    print(f"🔴 高危: {len(high)} 个")
    print(f"🟡 中危: {len(medium)} 个")
    print(f"🟢 低危: {len(low)} 个")
    print(f"ℹ️  信息: {len(info)} 个")
    print(f"📊 总计: {len(findings)} 个")
    print(f"⚡ 风险分数: {risk_score}")

    # 打印详细信息
    if high:
        print(f"\n{'─'*60}")
        print("🔴 高危漏洞")
        print(f"{'─'*60}")
        for f in high:
            print_finding(f, verbose, show_context)

    if medium:
        print(f"\n{'─'*60}")
        print("🟡 中危漏洞")
        print(f"{'─'*60}")
        for f in medium:
            print_finding(f, verbose, show_context)

    if low:
        print(f"\n{'─'*60}")
        print("🟢 低危漏洞")
        print(f"{'─'*60}")
        for f in low:
            print_finding(f, verbose, show_context)

    if info and verbose:
        print(f"\n{'─'*60}")
        print("ℹ️  信息提示")
        print(f"{'─'*60}")
        for f in info:
            print_finding(f, verbose, show_context)

def print_finding(finding, verbose=False, show_context=False):
    """打印单个发现"""
    risk = finding.get('risk', 'info')
    risk_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢', 'info': 'ℹ️'}.get(risk, '❓')

    print(f"\n{risk_icon} [{finding.get('type', '未知')}]")
    print(f"  文件: {finding.get('file', '未知')}")
    print(f"  行号: {finding.get('line', '未知')}")
    print(f"  函数: {finding.get('function', '未知')}")

    if 'variable' in finding:
        print(f"  变量: {finding['variable']}")

    if 'source' in finding:
        print(f"  来源: {finding['source']}")

    if 'chain' in finding:
        # 使用 helpers 中的 format_chain 函数
        if isinstance(finding['chain'], list):
            print(f"  调用链: {format_chain(finding['chain'])}")
        else:
            print(f"  调用链: {finding['chain']}")

    if 'note' in finding:
        print(f"  注意: {finding['note']}")

    if 'sanitizer' in finding:
        print(f"  净化函数: {finding['sanitizer']}")

    if 'sanitizer_note' in finding:
        print(f"  净化说明: {finding['sanitizer_note']}")

    if 'bypass_methods' in finding:
        print(f"  绕过方法:")
        for method in finding['bypass_methods']:
            print(f"    - {method}")

    if verbose and 'code' in finding:
        print(f"  代码: {finding['code']}")

    # 显示代码上下文
    if show_context and 'context' in finding:
        print(f"  上下文:")
        print(finding['context'])

def save_report(findings, target, output_dir=None):
    """保存报告到文件"""
    import datetime

    # 生成报告内容
    report_text = generate_report_text(findings)

    # 确定输出目录
    if output_dir is None:
        if os.path.isfile(target):
            output_dir = os.path.dirname(os.path.abspath(target))
        else:
            output_dir = os.path.abspath(target)

    # 生成文件名
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    target_name = os.path.basename(target).replace('.php', '')
    report_filename = f"audit_report_{target_name}_{timestamp}.txt"
    report_path = os.path.join(output_dir, report_filename)

    # 保存报告
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(report_text)

    return report_path

def save_json_report(findings, target, output_dir=None):
    """保存 JSON 格式报告"""
    import datetime

    # 确定输出目录
    if output_dir is None:
        if os.path.isfile(target):
            output_dir = os.path.dirname(os.path.abspath(target))
        else:
            output_dir = os.path.abspath(target)

    # 生成文件名
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    target_name = os.path.basename(target).replace('.php', '')
    report_filename = f"audit_report_{target_name}_{timestamp}.json"
    report_path = os.path.join(output_dir, report_filename)

    # 保存报告
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(findings, f, ensure_ascii=False, indent=2)

    return report_path

def main():
    parser = argparse.ArgumentParser(description='PHP 危险函数调用链追踪工具')
    parser.add_argument('target', help='要分析的 PHP 文件或目录')
    parser.add_argument('--verbose', '-v', action='store_true', help='显示详细信息')
    parser.add_argument('--json', '-j', action='store_true', help='输出 JSON 格式')
    parser.add_argument('--context', '-c', action='store_true', help='显示代码上下文')
    parser.add_argument('--report', '-r', action='store_true', help='生成完整报告并保存到文件')
    parser.add_argument('--output', '-o', help='指定报告输出目录')

    args = parser.parse_args()

    banner()

    target = args.target

    if os.path.isfile(target):
        findings = analyze_file(target, args.verbose, args.context)
    elif os.path.isdir(target):
        findings = analyze_directory(target, args.verbose, args.context)
    else:
        print(f"[错误] 目标不存在: {target}")
        sys.exit(1)

    if args.json:
        # JSON 格式输出到屏幕
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    elif args.report:
        # 生成报告并保存到文件
        report_path = save_report(findings, target, args.output)
        print(f"\n[完成] 报告已保存到: {report_path}")

        # 同时生成 JSON 版本
        json_path = save_json_report(findings, target, args.output)
        print(f"[完成] JSON 报告已保存到: {json_path}")

        # 在屏幕显示摘要
        risk_score = calculate_risk_score(findings)
        high = len([f for f in findings if f.get('risk') == 'high'])
        medium = len([f for f in findings if f.get('risk') == 'medium'])
        low = len([f for f in findings if f.get('risk') == 'low'])

        print(f"\n{'='*40}")
        print(f"审计摘要")
        print(f"{'='*40}")
        print(f"🔴 高危: {high}")
        print(f"🟡 中危: {medium}")
        print(f"🟢 低危: {low}")
        print(f"⚡ 风险分数: {risk_score}")
    else:
        print_report(findings, args.verbose, args.context)

if __name__ == '__main__':
    main()
