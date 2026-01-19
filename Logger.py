"""
日志记录类
用于记录OIDC登录过程中的详细信息，便于调试和问题排查
"""

import os
import json
from datetime import datetime
from typing import Any, Dict, Optional


class Logger:
    """日志记录类"""
    
    def __init__(
        self,
        log_file: Optional[str] = None,
        enabled: bool = True,
        logs_dir: str = 'logs'
    ):
        """
        构造函数
        
        Args:
            log_file: 日志文件路径
            enabled: 是否启用日志
            logs_dir: 日志目录
        """
        self.enabled = enabled
        
        if log_file is None:
            log_dir = logs_dir
            if not os.path.exists(log_dir):
                os.makedirs(log_dir, exist_ok=True)
            log_file = os.path.join(log_dir, f'oidc_{datetime.now().strftime("%Y-%m-%d")}.log')
        
        self.log_file = log_file
    
    def _log(
        self,
        level: str,
        message: str,
        context: Dict[str, Any] = None
    ):
        """
        记录日志
        
        Args:
            level: 日志级别（INFO, WARNING, ERROR）
            message: 日志消息
            context: 上下文数据
        """
        if not self.enabled:
            return
        
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        context_str = ''
        if context:
            try:
                context_str = ' | Context: ' + json.dumps(context, ensure_ascii=False, indent=2)
            except (TypeError, ValueError):
                context_str = ' | Context: ' + str(context)
        
        log_entry = f"[{timestamp}] [{level}] {message}{context_str}\n"
        
        with open(self.log_file, 'a', encoding='utf-8') as f:
            f.write(log_entry)
    
    def info(self, message: str, context: Dict[str, Any] = None):
        """记录信息日志"""
        self._log('INFO', message, context)
    
    def warning(self, message: str, context: Dict[str, Any] = None):
        """记录警告日志"""
        self._log('WARNING', message, context)
    
    def error(self, message: str, context: Dict[str, Any] = None):
        """记录错误日志"""
        self._log('ERROR', message, context)
    
    def debug(self, message: str, context: Dict[str, Any] = None):
        """记录调试日志"""
        self._log('DEBUG', message, context)
    
    def log_http_request(
        self,
        url: str,
        method: str,
        headers: Dict[str, str] = None,
        body: Any = None
    ):
        """记录HTTP请求详情"""
        self.debug('HTTP Request', {
            'url': url,
            'method': method,
            'headers': headers,
            'body': body,
        })
    
    def log_http_response(
        self,
        http_code: int,
        response: Any,
        curl_info: Dict[str, Any] = None
    ):
        """记录HTTP响应详情"""
        self.debug('HTTP Response', {
            'http_code': http_code,
            'response': response,
            'curl_info': curl_info,
        })
    
    def log_oidc_config(self, config: Dict[str, Any]):
        """记录OIDC配置"""
        safe_config = {
            'issuer': config.get('issuer', 'N/A'),
            'client_id': config.get('client_id', 'N/A'),
            'redirect_uri': config.get('redirect_uri', 'N/A'),
            'scope': config.get('scope', 'N/A'),
        }
        self.info('OIDC Configuration', safe_config)
    
    def log_user_info(self, user_info: Dict[str, Any]):
        """记录用户信息"""
        self.info('User Info', user_info)
    
    def log_token_info(self, token_data: Dict[str, Any]):
        """记录Token信息"""
        # 隐藏敏感信息
        safe_token_data = token_data.copy()
        if 'access_token' in safe_token_data:
            access_token = safe_token_data['access_token']
            if len(access_token) > 20:
                safe_token_data['access_token'] = access_token[:20] + '...'
            else:
                safe_token_data['access_token'] = access_token[:3] + '...'
        
        if 'id_token' in safe_token_data:
            id_token = safe_token_data['id_token']
            if len(id_token) > 20:
                safe_token_data['id_token'] = id_token[:20] + '...'
            else:
                safe_token_data['id_token'] = id_token[:3] + '...'
        
        if 'refresh_token' in safe_token_data:
            refresh_token = safe_token_data['refresh_token']
            if len(refresh_token) > 20:
                safe_token_data['refresh_token'] = refresh_token[:20] + '...'
            else:
                safe_token_data['refresh_token'] = refresh_token[:3] + '...'
        
        self.info('Token Info', safe_token_data)
    
    def get_log_file(self) -> str:
        """获取日志文件路径"""
        return self.log_file
    
    def clear(self):
        """清空日志文件"""
        if os.path.exists(self.log_file):
            with open(self.log_file, 'w', encoding='utf-8') as f:
                f.write('')
    
    def read_recent(self, lines: int = 50) -> str:
        """读取最近的日志"""
        if not os.path.exists(self.log_file):
            return '日志文件不存在'
        
        with open(self.log_file, 'r', encoding='utf-8') as f:
            all_lines = f.readlines()
            recent_lines = all_lines[-lines:]
            return ''.join(recent_lines)
    
    def get_stats(self) -> Dict[str, int]:
        """获取日志统计"""
        stats = {
            'INFO': 0,
            'WARNING': 0,
            'ERROR': 0,
            'DEBUG': 0,
            'total': 0,
        }
        
        if not os.path.exists(self.log_file):
            return stats
        
        with open(self.log_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                # 解析日志行
                import re
                pattern = r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[(\w+)\] (.+)'
                match = re.match(pattern, line)
                if match:
                    level = match.group(2)
                    if level in stats:
                        stats[level] += 1
                    stats['total'] += 1
        
        return stats
