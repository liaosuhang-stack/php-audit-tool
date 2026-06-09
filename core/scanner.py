"""
Phase 1: 基础扫描器
使用正则表达式进行基础的危险函数检测
"""

import re
from typing import List, Dict, Any

class Scanner:
    """基础扫描器 - Phase 1"""

    def __init__(self):
        # 外部输入源
        self.sources = [
            '$_GET', '$_POST', '$_REQUEST', '$_COOKIE',
            '$_FILES', '$_SERVER', '$_ENV', '$_SESSION',
            'php://input', 'php://stdin'
        ]

        # 危险函数分类
        self.sinks = {
            'code_exec': ['eval', 'assert', 'create_function', 'preg_replace'],
            'cmd_exec': ['system', 'exec', 'shell_exec', 'passthru', 'proc_open', 'popen', 'pcntl_exec'],
            'file_inc': ['include', 'include_once', 'require', 'require_once'],
            'file_read': ['file_get_contents', 'readfile', 'fopen', 'file', 'highlight_file', 'show_source'],
            'file_write': ['file_put_contents', 'fwrite', 'fputs', 'move_uploaded_file'],
            'sql_exec': ['mysqli_query', 'mysql_query', 'pg_query', 'sqlite_query'],
            'code_eval': ['call_user_func', 'call_user_func_array', 'array_map', 'array_filter', 'usort'],
            'unserialize': ['unserialize'],
        }

        # 风险等级映射
        self.risk_levels = {
            'code_exec': 'high',
            'cmd_exec': 'high',
            'file_inc': 'high',
            'file_read': 'medium',
            'file_write': 'high',
            'sql_exec': 'medium',
            'code_eval': 'high',
            'unserialize': 'high',
        }

    def scan(self, filepath: str, code: str) -> List[Dict[str, Any]]:
        """扫描 PHP 代码，返回发现列表"""
        findings = []
        lines = code.split('\n')

        for sink_type, sink_list in self.sinks.items():
            for sink_func in sink_list:
                # 构建正则表达式，匹配函数调用
                # 匹配: function_name($var) 或 function_name("string")
                pattern = rf'{sink_func}\s*\(([^)]+)\)'

                for line_num, line in enumerate(lines, 1):
                    # 跳过注释
                    stripped = line.strip()
                    if stripped.startswith('//') or stripped.startswith('#') or stripped.startswith('/*'):
                        continue

                    matches = re.finditer(pattern, line, re.IGNORECASE)
                    for match in matches:
                        args = match.group(1).strip()

                        # 检查参数是否包含外部输入
                        source_found = self._check_source_in_args(args, filepath, line_num)

                        if source_found:
                            finding = {
                                'type': sink_type,
                                'risk': self.risk_levels.get(sink_type, 'medium'),
                                'file': filepath,
                                'line': line_num,
                                'function': sink_func,
                                'args': args,
                                'source': source_found,
                                'code': line.strip(),
                            }
                            findings.append(finding)

        return findings

    def _check_source_in_args(self, args: str, filepath: str, line_num: int) -> str:
        """检查参数中是否包含外部输入源"""
        for source in self.sources:
            if source in args:
                return source
        return None

    def find_variable_assignments(self, code: str) -> Dict[str, str]:
        """找到所有变量赋值关系"""
        assignments = {}
        pattern = r'(\$\w+)\s*=\s*([^;]+);'

        for match in re.finditer(pattern, code):
            var_name = match.group(1)
            source_val = match.group(2).strip()
            assignments[var_name] = source_val

        return assignments

    def find_direct_source_calls(self, code: str) -> List[Dict[str, Any]]:
        """找到所有直接使用外部输入的地方"""
        findings = []
        lines = code.split('\n')

        for source in self.sources:
            # 匹配直接使用外部输入的情况
            pattern = rf'{re.escape(source)}\s*\[?\s*[\'"]\w+[\'"]\s*\]?'

            for line_num, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith('//') or stripped.startswith('#'):
                    continue

                matches = re.finditer(pattern, line)
                for match in matches:
                    findings.append({
                        'type': 'direct_source',
                        'risk': 'info',
                        'file': '',
                        'line': line_num,
                        'source': source,
                        'code': line.strip(),
                    })

        return findings
