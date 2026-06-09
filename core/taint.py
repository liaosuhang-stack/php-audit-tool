"""
Phase 2: 污点传播分析器
追踪变量从外部输入到危险函数的完整路径
"""

import re
from typing import List, Dict, Any, Set, Optional

class TaintAnalyzer:
    """污点传播分析器 - Phase 2"""

    def __init__(self):
        # 外部输入源
        self.sources = [
            '$_GET', '$_POST', '$_REQUEST', '$_COOKIE',
            '$_FILES', '$_SERVER', '$_ENV', '$_SESSION',
        ]

        # 危险函数
        self.sinks = {
            'code_exec': ['eval', 'assert', 'create_function'],
            'cmd_exec': ['system', 'exec', 'shell_exec', 'passthru', 'proc_open', 'popen'],
            'file_inc': ['include', 'include_once', 'require', 'require_once'],
            'file_read': ['file_get_contents', 'readfile', 'fopen', 'file'],
            'file_write': ['file_put_contents', 'fwrite', 'move_uploaded_file'],
            'unserialize': ['unserialize'],
        }

        # 净化函数（sanitizers）
        self.sanitizers = {
            'intval': {'safe_for': ['sql_exec'], 'risk_reduction': 'high'},
            'floatval': {'safe_for': ['sql_exec'], 'risk_reduction': 'high'},
            'htmlspecialchars': {'safe_for': ['xss'], 'risk_reduction': 'medium'},
            'htmlentities': {'safe_for': ['xss'], 'risk_reduction': 'medium'},
            'strip_tags': {'safe_for': ['xss'], 'risk_reduction': 'medium'},
            'addslashes': {'safe_for': ['sql_exec'], 'risk_reduction': 'medium'},
            'mysqli_real_escape_string': {'safe_for': ['sql_exec'], 'risk_reduction': 'high'},
            'mysql_real_escape_string': {'safe_for': ['sql_exec'], 'risk_reduction': 'high'},
            'escapeshellarg': {'safe_for': ['cmd_exec'], 'risk_reduction': 'high'},
            'escapeshellcmd': {'safe_for': ['cmd_exec'], 'risk_reduction': 'medium'},
        }

        # 变量状态表
        self.var_states = {}

    def analyze(self, filepath: str, code: str) -> List[Dict[str, Any]]:
        """分析代码中的污点传播"""
        findings = []
        lines = code.split('\n')

        # 重置变量状态
        self.var_states = {}

        # 第一遍：建立变量赋值关系和污点标记
        self._build_taint_map(code)

        # 第二遍：检查危险函数调用
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('//') or stripped.startswith('#') or stripped.startswith('/*'):
                continue

            # 检查每个危险函数
            for sink_type, sink_list in self.sinks.items():
                for sink_func in sink_list:
                    finding = self._check_sink_call(filepath, line_num, line, sink_func, sink_type)
                    if finding:
                        findings.append(finding)

        return findings

    def _build_taint_map(self, code: str):
        """构建污点传播图"""
        lines = code.split('\n')

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith('//') or stripped.startswith('#'):
                continue

            # 匹配变量赋值
            # 模式1: $var = value;
            assign_pattern = r'(\$\w+)\s*=\s*([^;]+);'
            for match in re.finditer(assign_pattern, line):
                var_name = match.group(1)
                value = match.group(2).strip()
                self._process_assignment(var_name, value)

            # 模式2: $var = function_call(args);
            func_pattern = r'(\$\w+)\s*=\s*(\w+)\s*\(([^)]*)\)'
            for match in re.finditer(func_pattern, line):
                var_name = match.group(1)
                func_name = match.group(2)
                args = match.group(3)
                self._process_function_assignment(var_name, func_name, args)

    def _process_assignment(self, var_name: str, value: str):
        """处理变量赋值"""
        # 检查是否直接来自外部输入
        for source in self.sources:
            if source in value:
                self.var_states[var_name] = {
                    'tainted': True,
                    'sources': [source],
                    'sanitized': False,
                    'sanitizer': None,
                    'chain': [source, var_name],
                }
                return

        # 检查是否来自其他变量
        if value.startswith('$'):
            source_var = value
            if source_var in self.var_states:
                source_state = self.var_states[source_var]
                self.var_states[var_name] = {
                    'tainted': source_state['tainted'],
                    'sources': source_state['sources'].copy(),
                    'sanitized': source_state['sanitized'],
                    'sanitizer': source_state['sanitizer'],
                    'chain': source_state['chain'] + [var_name],
                }
                return

        # 检查字符串拼接
        concat_pattern = r'(\$\w+)\s*\.\s*(\$\w+|\w+)'
        for match in re.finditer(concat_pattern, value):
            left = match.group(1)
            right = match.group(2)

            if left in self.var_states and self.var_states[left]['tainted']:
                self.var_states[var_name] = {
                    'tainted': True,
                    'sources': self.var_states[left]['sources'].copy(),
                    'sanitized': False,
                    'sanitizer': None,
                    'chain': self.var_states[left]['chain'] + [var_name],
                }
                return

        # 默认：未被污染
        if var_name not in self.var_states:
            self.var_states[var_name] = {
                'tainted': False,
                'sources': [],
                'sanitized': False,
                'sanitizer': None,
                'chain': [],
            }

    def _process_function_assignment(self, var_name: str, func_name: str, args: str):
        """处理函数返回值赋值"""
        # 检查是否是净化函数
        if func_name in self.sanitizers:
            # 检查参数是否被污染
            for arg in args.split(','):
                arg = arg.strip()
                if arg.startswith('$') and arg in self.var_states:
                    source_state = self.var_states[arg]
                    if source_state['tainted']:
                        self.var_states[var_name] = {
                            'tainted': True,
                            'sources': source_state['sources'].copy(),
                            'sanitized': True,
                            'sanitizer': func_name,
                            'chain': source_state['chain'] + [f'{func_name}()', var_name],
                        }
                        return

        # 检查是否是危险函数（可能返回被污染的数据）
        for sink_type, sink_list in self.sinks.items():
            if func_name in sink_list:
                # 危险函数的返回值可能被污染
                self.var_states[var_name] = {
                    'tainted': True,
                    'sources': ['function_return'],
                    'sanitized': False,
                    'sanitizer': None,
                    'chain': [f'{func_name}()', var_name],
                }
                return

        # 普通函数：继承参数的污点状态
        for arg in args.split(','):
            arg = arg.strip()
            if arg.startswith('$') and arg in self.var_states:
                source_state = self.var_states[arg]
                if source_state['tainted']:
                    self.var_states[var_name] = {
                        'tainted': True,
                        'sources': source_state['sources'].copy(),
                        'sanitized': source_state['sanitized'],
                        'sanitizer': source_state['sanitizer'],
                        'chain': source_state['chain'] + [var_name],
                    }
                    return

    def _check_sink_call(self, filepath: str, line_num: int, line: str,
                         sink_func: str, sink_type: str) -> Optional[Dict[str, Any]]:
        """检查危险函数调用"""
        # 匹配函数调用
        pattern = rf'{sink_func}\s*\(([^)]+)\)'
        match = re.search(pattern, line, re.IGNORECASE)

        if not match:
            return None

        args = match.group(1).strip()

        # 提取变量名
        var_pattern = r'\$(\w+)'
        var_matches = re.findall(var_pattern, args)

        for var_name in var_matches:
            var_name = '$' + var_name

            if var_name in self.var_states:
                state = self.var_states[var_name]

                if state['tainted']:
                    # 计算风险等级
                    risk = self._calculate_risk(sink_type, state)

                    finding = {
                        'type': sink_type,
                        'risk': risk,
                        'file': filepath,
                        'line': line_num,
                        'function': sink_func,
                        'variable': var_name,
                        'source': ', '.join(state['sources']),
                        'chain': ' → '.join(state['chain']),
                        'sanitized': state['sanitized'],
                        'sanitizer': state['sanitizer'],
                        'code': line.strip(),
                    }

                    # 添加备注
                    if state['sanitized']:
                        finding['note'] = f"变量经过 {state['sanitizer']} 处理，但可能不足以阻止 {sink_type}"

                    return finding

        return None

    def _calculate_risk(self, sink_type: str, state: Dict) -> str:
        """计算风险等级"""
        if not state['tainted']:
            return 'info'

        if state['sanitized']:
            # 被净化过，降低风险
            sanitizer = state['sanitizer']
            if sanitizer in self.sanitizers:
                safe_for = self.sanitizers[sanitizer]['safe_for']
                if sink_type in safe_for:
                    return 'low'
                else:
                    return 'medium'
            return 'medium'

        # 未被净化，高风险
        return 'high'

    def get_taint_chain(self, var_name: str) -> List[str]:
        """获取变量的污点传播链"""
        if var_name in self.var_states:
            return self.var_states[var_name]['chain']
        return []
