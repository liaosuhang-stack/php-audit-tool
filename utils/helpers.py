"""
工具函数模块
"""

import os
import re
from typing import List, Dict

def get_php_files(directory: str) -> List[str]:
    """获取目录中所有 PHP 文件"""
    php_files = []

    for root, dirs, files in os.walk(directory):
        # 跳过常见非代码目录
        dirs[:] = [d for d in dirs if d not in [
            'vendor', 'node_modules', '.git', '.svn',
            'cache', 'logs', 'temp', 'tmp'
        ]]

        for file in files:
            if file.endswith('.php'):
                php_files.append(os.path.join(root, file))

    return php_files

def read_file_safe(filepath: str) -> str:
    """安全读取文件内容"""
    encodings = ['utf-8', 'gbk', 'gb2312', 'latin-1']

    for encoding in encodings:
        try:
            with open(filepath, 'r', encoding=encoding) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
        except Exception as e:
            return f"Error reading file: {e}"

    return "Error: Could not decode file"

def extract_line_context(code: str, line_num: int, context_lines: int = 3) -> str:
        """提取代码行的上下文"""
        lines = code.split('\n')
        start = max(0, line_num - context_lines - 1)
        end = min(len(lines), line_num + context_lines)

        context = []
        for i in range(start, end):
            marker = ">>>" if i == line_num - 1 else "   "
            context.append(f"{marker} {i+1:4d} | {lines[i]}")

        return '\n'.join(context)

def format_chain(chain: List[str]) -> str:
        """格式化调用链"""
        return ' → '.join(chain)

def calculate_risk_score(findings: List[Dict]) -> int:
        """计算总体风险分数"""
        score = 0
        risk_weights = {
            'high': 10,
            'medium': 5,
            'low': 2,
            'info': 1,
        }

        for finding in findings:
            risk = finding.get('risk', 'info')
            score += risk_weights.get(risk, 0)

        return score

def generate_report_text(findings: List[Dict]) -> str:
        """生成文本格式报告"""
        if not findings:
            return "未发现安全问题"

        lines = []
        lines.append("=" * 60)
        lines.append("PHP 代码安全审计报告")
        lines.append("=" * 60)

        # 统计
        high = len([f for f in findings if f.get('risk') == 'high'])
        medium = len([f for f in findings if f.get('risk') == 'medium'])
        low = len([f for f in findings if f.get('risk') == 'low'])
        info = len([f for f in findings if f.get('risk') == 'info'])

        lines.append(f"\n发现 {len(findings)} 个安全问题:")
        lines.append(f"  高危: {high}")
        lines.append(f"  中危: {medium}")
        lines.append(f"  低危: {low}")
        lines.append(f"  信息: {info}")

        # 风险分数
        score = calculate_risk_score(findings)
        lines.append(f"\n风险分数: {score}")

        # 详细发现
        lines.append("\n" + "-" * 60)
        lines.append("详细发现:")
        lines.append("-" * 60)

        for i, finding in enumerate(findings, 1):
            risk = finding.get('risk', 'info')
            risk_icon = {'high': '🔴', 'medium': '🟡', 'low': '🟢', 'info': 'ℹ️'}.get(risk, '❓')

            lines.append(f"\n{i}. {risk_icon} [{finding.get('type', '未知')}]")
            lines.append(f"   文件: {finding.get('file', '未知')}")
            lines.append(f"   行号: {finding.get('line', '未知')}")
            lines.append(f"   函数: {finding.get('function', '未知')}")

            if 'variable' in finding:
                lines.append(f"   变量: {finding['variable']}")

            if 'source' in finding:
                lines.append(f"   来源: {finding['source']}")

            if 'chain' in finding:
                lines.append(f"   调用链: {finding['chain']}")

            if 'note' in finding:
                lines.append(f"   注意: {finding['note']}")

            if 'bypass_methods' in finding:
                lines.append(f"   绕过方法:")
                for method in finding['bypass_methods']:
                    lines.append(f"     - {method}")

        return '\n'.join(lines)
