"""
OIDC 配置获取类
通过Well-Known URL动态获取OIDC提供商的配置信息
"""

import json
import os
import hashlib
import requests
from typing import Dict, Optional, Any


class OIDCConfig:
    """OIDC配置获取类"""
    
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        scope: str = 'openid profile email',
        cache_dir: str = 'cache'
    ):
        """
        构造函数
        
        Args:
            issuer: OIDC提供商的Issuer URL
            client_id: 客户端ID
            client_secret: 客户端密钥
            redirect_uri: 回调地址
            scope: 请求的作用域
            cache_dir: 缓存目录
        """
        self.issuer = issuer.rstrip('/')
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scope = scope
        self.cache_dir = cache_dir
        
        # 计算缓存文件名
        issuer_hash = hashlib.md5(self.issuer.encode()).hexdigest()
        self.config_cache_file = os.path.join(cache_dir, f'oidc_config_{issuer_hash}.json')
        self.config_cache: Optional[Dict[str, Any]] = None
        
        # 确保缓存目录存在
        os.makedirs(cache_dir, exist_ok=True)
    
    def _get_well_known_url(self) -> str:
        """获取Well-Known配置URL"""
        return f"{self.issuer}/.well-known/openid-configuration"
    
    def _load_from_cache(self) -> Optional[Dict[str, Any]]:
        """从缓存加载配置"""
        if os.path.exists(self.config_cache_file):
            try:
                with open(self.config_cache_file, 'r', encoding='utf-8') as f:
                    cache_data = json.load(f)
                    if cache_data and 'expires_at' in cache_data and cache_data['expires_at'] > int(__import__('time').time()):
                        return cache_data['config']
            except (json.JSONDecodeError, IOError):
                pass
        return None
    
    def _save_to_cache(self, config: Dict[str, Any], ttl: int = 3600):
        """保存配置到缓存"""
        import time
        cache_dir = os.path.dirname(self.config_cache_file)
        if not os.path.exists(cache_dir):
            os.makedirs(cache_dir, exist_ok=True)
        
        cache_data = {
            'config': config,
            'expires_at': int(time.time()) + ttl,
        }
        
        with open(self.config_cache_file, 'w', encoding='utf-8') as f:
            json.dump(cache_data, f, indent=2, ensure_ascii=False)
    
    def fetch_discovery_config(self, use_cache: bool = True) -> Dict[str, Any]:
        """
        从Well-Known URL获取OIDC配置
        
        Args:
            use_cache: 是否使用缓存
            
        Returns:
            OIDC配置字典
            
        Raises:
            Exception: 获取配置失败时抛出
        """
        # 尝试从缓存加载
        if use_cache:
            cached_config = self._load_from_cache()
            if cached_config:
                self.config_cache = cached_config
                return cached_config
        
        well_known_url = self._get_well_known_url()
        
        try:
            response = requests.get(
                well_known_url,
                headers={'Accept': 'application/json'},
                timeout=30,
                verify=True
            )
            response.raise_for_status()
        except requests.RequestException as e:
            raise Exception(f"请求Well-Known配置失败: {str(e)}")
        
        try:
            config = response.json()
        except json.JSONDecodeError as e:
            raise Exception(f"解析Well-Known配置失败: {str(e)}")
        
        # 验证必需的端点
        required_endpoints = [
            'authorization_endpoint',
            'token_endpoint',
            'userinfo_endpoint',
        ]
        
        for endpoint in required_endpoints:
            if endpoint not in config:
                raise Exception(f"Well-Known配置缺少必需的端点: {endpoint}")
        
        # 保存到缓存
        self._save_to_cache(config)
        self.config_cache = config
        
        return config
    
    def get_authorization_endpoint(self) -> str:
        """获取授权端点"""
        if not self.config_cache:
            self.fetch_discovery_config()
        return self.config_cache['authorization_endpoint']
    
    def get_token_endpoint(self) -> str:
        """获取Token端点"""
        if not self.config_cache:
            self.fetch_discovery_config()
        return self.config_cache['token_endpoint']
    
    def get_userinfo_endpoint(self) -> str:
        """获取用户信息端点"""
        if not self.config_cache:
            self.fetch_discovery_config()
        return self.config_cache['userinfo_endpoint']
    
    def get_jwks_uri(self) -> Optional[str]:
        """获取JWKS端点"""
        if not self.config_cache:
            self.fetch_discovery_config()
        return self.config_cache.get('jwks_uri')
    
    def get_end_session_endpoint(self) -> Optional[str]:
        """获取注销端点"""
        if not self.config_cache:
            self.fetch_discovery_config()
        return self.config_cache.get('end_session_endpoint')
    
    def get_client_id(self) -> str:
        """获取客户端ID"""
        return self.client_id
    
    def get_client_secret(self) -> str:
        """获取客户端密钥"""
        return self.client_secret
    
    def get_redirect_uri(self) -> str:
        """获取回调地址"""
        return self.redirect_uri
    
    def get_scope(self) -> str:
        """获取作用域"""
        return self.scope
    
    def get_issuer(self) -> str:
        """获取Issuer"""
        return self.issuer
    
    def get_config(self) -> Dict[str, Any]:
        """获取完整的配置数组"""
        if not self.config_cache:
            self.fetch_discovery_config()
        
        return {
            'issuer': self.issuer,
            'authorization_endpoint': self.get_authorization_endpoint(),
            'token_endpoint': self.get_token_endpoint(),
            'userinfo_endpoint': self.get_userinfo_endpoint(),
            'jwks_uri': self.get_jwks_uri(),
            'end_session_endpoint': self.get_end_session_endpoint(),
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'redirect_uri': self.redirect_uri,
            'scope': self.scope,
        }
    
    def clear_cache(self):
        """清除配置缓存"""
        if os.path.exists(self.config_cache_file):
            os.remove(self.config_cache_file)
        self.config_cache = None
