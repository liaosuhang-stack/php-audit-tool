"""
Phase 3: 规则引擎
整合审计知识，提供专业的风险评估
"""

import re
from typing import List, Dict, Any

class RulesEngine:
    """规则引擎 - Phase 3"""

    def __init__(self):
        # 净化函数规则
        self.sanitizers = {
            # 输入净化
            'intval': {
                'safe_for': ['sql_exec', 'code_exec'],
                'risk_reduction': 'high',
                'note': 'intval 通常安全，但需注意用法'
            },
            'floatval': {
                'safe_for': ['sql_exec'],
                'risk_reduction': 'high',
                'note': '浮点数转换，通常安全'
            },
            'strval': {
                'safe_for': [],
                'risk_reduction': 'none',
                'note': '字符串转换，不提供安全保护'
            },

            # HTML 净化
            'htmlspecialchars': {
                'safe_for': ['xss'],
                'risk_reduction': 'medium',
                'note': '阻止 XSS，但不阻止代码执行'
            },
            'htmlentities': {
                'safe_for': ['xss'],
                'risk_reduction': 'medium',
                'note': '阻止 XSS，但不阻止代码执行'
            },
            'strip_tags': {
                'safe_for': ['xss'],
                'risk_reduction': 'medium',
                'note': '去除标签，但可能被绕过'
            },

            # SQL 净化
            'addslashes': {
                'safe_for': ['sql_exec'],
                'risk_reduction': 'medium',
                'note': 'GBK 编码下可能被宽字节绕过'
            },
            'mysqli_real_escape_string': {
                'safe_for': ['sql_exec'],
                'risk_reduction': 'high',
                'note': '较安全，但需配合正确的字符集'
            },
            'mysql_real_escape_string': {
                'safe_for': ['sql_exec'],
                'risk_reduction': 'high',
                'note': '已废弃，建议使用 PDO'
            },

            # 命令注入净化
            'escapeshellarg': {
                'safe_for': ['cmd_exec'],
                'risk_reduction': 'high',
                'note': '较安全的命令参数转义'
            },
            'escapeshellcmd': {
                'safe_for': ['cmd_exec'],
                'risk_reduction': 'medium',
                'note': '可能被某些字符绕过'
            },

            # 路径净化
            'basename': {
                'safe_for': ['file_inc', 'file_read', 'file_write'],
                'risk_reduction': 'medium',
                'note': '去除路径信息，但可能被编码绕过'
            },
            'realpath': {
                'safe_for': ['file_inc', 'file_read', 'file_write'],
                'risk_reduction': 'high',
                'note': '解析真实路径，较安全'
            },
        }

        # 绕过规则
        self.bypass_rules = {
            'addslashes': [
                'GBK 宽字节注入：%bf%27 → %bf%5c%27',
                '使用 mysqli_real_escape_string 替代',
            ],
            'htmlspecialchars': [
                '默认不编码单引号，需指定 ENT_QUOTES',
                '不阻止代码执行，只阻止 XSS',
            ],
            'strip_tags': [
                '可能被特殊字符绕过',
                '不阻止代码执行',
            ],
            'intval': [
                '只取整数部分，小数点后内容被丢弃',
                '对于 SQL 注入通常安全',
            ],
        }

        # 危险模式
        self.dangerous_patterns = [
            {
                'pattern': r'eval\s*\(\s*\$_',
                'risk': 'high',
                'type': 'code_exec',
                'note': '直接将外部输入传入 eval，极其危险'
            },
            {
                'pattern': r'system\s*\(\s*\$_',
                'risk': 'high',
                'type': 'cmd_exec',
                'note': '直接将外部输入传入 system，极其危险'
            },
            {
                'pattern': r'include\s*\(\s*\$_',
                'risk': 'high',
                'type': 'file_inc',
                'note': '直接将外部输入传入 include，可能导致任意文件包含'
            },
            {
                'pattern': r'unserialize\s*\(\s*\$_',
                'risk': 'high',
                'type': 'unserialize',
                'note': '反序列化用户输入，可能导致 RCE'
            },
            {
                'pattern': r'preg_replace\s*\(.*/e',
                'risk': 'high',
                'type': 'code_exec',
                'note': '使用 /e 修饰符的 preg_replace，等同于 eval'
            },
            {
                'pattern': r'assert\s*\(\s*\$',
                'risk': 'high',
                'type': 'code_exec',
                'note': 'assert 中的代码会被执行'
            },
            {
                'pattern': r'call_user_func\s*\(\s*\$_',
                'risk': 'high',
                'type': 'code_exec',
                'note': '动态函数调用，极其危险'
            },
            {
                'pattern': r'extract\s*\(\s*\$_',
                'risk': 'high',
                'type': 'variable_overwrite',
                'note': '可能导致变量覆盖'
            },
            {
                'pattern': r'\$\$\w+',
                'risk': 'medium',
                'type': 'variable_variable',
                'note': '可变变量，可能导致变量覆盖'
            },
        ]

    def evaluate(self, filepath: str, code: str, taint_findings: List[Dict]) -> List[Dict[str, Any]]:
        """评估污点分析结果，应用规则引擎"""
        findings = []
        lines = code.split('\n')

        # 处理污点分析的发现
        for finding in taint_findings:
            enhanced = self._enhance_finding(finding)
            findings.append(enhanced)

        # 检查危险模式
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('//') or stripped.startswith('#'):
                continue

            for pattern_info in self.dangerous_patterns:
                if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                    finding = {
                        'type': pattern_info['type'],
                        'risk': pattern_info['risk'],
                        'file': filepath,
                        'line': line_num,
                        'function': self._extract_function(line),
                        'note': pattern_info['note'],
                        'code': line.strip(),
                    }
                    findings.append(finding)

        return findings

    def _enhance_finding(self, finding: Dict) -> Dict:
        """增强发现信息"""
        enhanced = finding.copy()

        # 如果有净化函数，添加绕过提示
        if finding.get('sanitized') and finding.get('sanitizer'):
            sanitizer = finding['sanitizer']
            if sanitizer in self.sanitizers:
                sanitizer_info = self.sanitizers[sanitizer]
                enhanced['sanitizer_note'] = sanitizer_info['note']

                # 检查是否有绕过方法
                if sanitizer in self.bypass_rules:
                    enhanced['bypass_methods'] = self.bypass_rules[sanitizer]

        # 添加风险说明
        risk = finding.get('risk', 'info')
        enhanced['risk_description'] = self._get_risk_description(risk, finding.get('type'))

        return enhanced

    def _get_risk_description(self, risk: str, vuln_type: str) -> str:
        """获取风险描述"""
        descriptions = {
            'high': {
                'code_exec': '可执行任意代码，可能导致服务器被控制',
                'cmd_exec': '可执行系统命令，可能导致服务器被控制',
                'file_inc': '可包含任意文件，可能导致代码执行',
                'file_write': '可写入任意文件，可能导致 WebShell',
                'unserialize': '反序列化漏洞，可能导致代码执行',
                'default': '高危漏洞，建议立即修复',
            },
            'medium': {
                'file_read': '可读取任意文件，可能泄露敏感信息',
                'sql_exec': 'SQL 注入，可能泄露或篡改数据',
                'default': '中危漏洞，建议尽快修复',
            },
            'low': {
                'default': '低危漏洞，建议评估后修复',
            },
            'info': {
                'default': '信息提示，建议人工确认',
            },
        }

        if risk in descriptions:
            if vuln_type and vuln_type in descriptions[risk]:
                return descriptions[risk][vuln_type]
            return descriptions[risk]['default']
        return '未知风险'

    def _extract_function(self, line: str) -> str:
        """从代码行中提取函数名"""
        pattern = r'(\w+)\s*\('
        match = re.search(pattern, line)
        if match:
            return match.group(1)
        return 'unknown'

    def get_sanitizer_info(self, func_name: str) -> Dict:
        """获取净化函数信息"""
        return self.sanitizers.get(func_name)

    def get_bypass_methods(self, func_name: str) -> List[str]:
        """获取绕过方法"""
        return self.bypass_rules.get(func_name, [])

    def add_custom_rule(self, rule: Dict):
        """添加自定义规则"""
        self.dangerous_patterns.append(rule)

    def add_custom_sanitizer(self, name: str, info: Dict):
        """添加自定义净化函数"""
        self.sanitizers[name] = info
