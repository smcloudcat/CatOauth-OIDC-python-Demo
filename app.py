"""
OIDC 用户登录系统 (Python Flask版本)

一个基于Python Flask实现的标准OpenID Connect (OIDC) 协议用户登录系统，
支持通过Well-Known URL动态获取配置信息，并展示获取到的用户信息。

该示例主要用于对接CatOauth (https://oauth.lwcat.cn/)，但其他符合标准OIDC协议的也是可以对接的
"""

import os
import json
import secrets
from urllib.parse import urlencode, urlparse
from flask import Flask, session, redirect, request, render_template_string, url_for, jsonify
import requests
import jwt

from config import OIDC_CONFIG, SESSION_CONFIG, APP_CONFIG, CACHE_DIR, LOGS_DIR
from OIDCConfig import OIDCConfig
from Logger import Logger

# 确保必要的目录存在
os.makedirs(CACHE_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

# 创建Flask应用
app = Flask(__name__)
app.secret_key = SESSION_CONFIG['secret_key']

# 创建日志实例
logger = Logger(logs_dir=LOGS_DIR)


def get_oidc_config() -> OIDCConfig:
    """创建OIDC配置实例"""
    return OIDCConfig(
        issuer=OIDC_CONFIG['issuer'],
        client_id=OIDC_CONFIG['client_id'],
        client_secret=OIDC_CONFIG['client_secret'],
        redirect_uri=OIDC_CONFIG['redirect_uri'],
        scope=OIDC_CONFIG['scope'],
        cache_dir=CACHE_DIR
    )


# 按 jwks_uri 缓存 PyJWKClient，避免每次回调都重新拉取 JWKS
_JWKS_CLIENTS = {}


def verify_id_token(id_token: str, client_id: str, issuer: str,
                    jwks_uri: str, nonce: str = None) -> dict:
    """
    校验 ID Token：签名（RS256，按 header 中的 kid 匹配 JWKS 公钥）
    以及 iss / aud / exp 等声明；并校验 nonce 防重放。

    Raises:
        ValueError: 校验失败时抛出，调用方不得使用未通过校验的 claims
    """
    if not jwks_uri:
        raise ValueError('Well-Known配置缺少 jwks_uri')

    jwks_client = _JWKS_CLIENTS.get(jwks_uri)
    if jwks_client is None:
        jwks_client = jwt.PyJWKClient(jwks_uri, cache_keys=True)
        _JWKS_CLIENTS[jwks_uri] = jwks_client

    try:
        # 按 ID Token header 中的 kid 精确取签名公钥
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=['RS256'],
            audience=client_id,
            issuer=issuer,
            options={'require': ['exp', 'iat', 'aud', 'iss']},
        )
    except jwt.PyJWTError as e:
        raise ValueError(f'签名或声明校验失败: {str(e)}')

    if nonce and claims.get('nonce') != nonce:
        raise ValueError('nonce 不匹配')

    return claims


def render_error(message: str, debug_info: dict = None, code: int = 400):
    """渲染错误页面"""
    debug_html = ''
    if debug_info:
        debug_html = f'''
        <div style="margin-top: 20px; padding: 15px; background: #fff3cd; border-radius: 8px; text-align: left;">
            <strong>调试信息:</strong><br>
            <pre style="white-space: pre-wrap; word-wrap: break-word; font-size: 12px; margin: 10px 0;">{json.dumps(debug_info, ensure_ascii=False, indent=2)}</pre>
        </div>
        '''
    
    return f'''
    <!DOCTYPE html>
    <html lang="zh-CN">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>错误</title>
        <style>
            body {{ font-family: Arial, sans-serif; background: #f5f5f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
            .error-container {{ background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); text-align: center; max-width: 600px; width: 100%; }}
            .error-icon {{ font-size: 48px; margin-bottom: 20px; }}
            .error-title {{ color: #d32f2f; margin-bottom: 10px; }}
            .error-message {{ color: #666; margin-bottom: 20px; }}
            .back-btn {{ display: inline-block; background: #667eea; color: white; text-decoration: none; padding: 10px 24px; border-radius: 4px; margin: 10px; }}
            .log-btn {{ display: inline-block; background: #4caf50; color: white; text-decoration: none; padding: 10px 24px; border-radius: 4px; margin: 10px; }}
        </style>
    </head>
    <body>
        <div class="error-container">
            <div class="error-icon">❌</div>
            <h2 class="error-title">登录失败</h2>
            <p class="error-message">{message}</p>
            {debug_html}
            <div>
                <a href="/login" class="back-btn">返回登录</a>
                <a href="/view_logs" class="log-btn">查看日志</a>
            </div>
        </div>
    </body>
    </html>
    ''', code


# ==================== 路由定义 ====================

@app.route('/')
def index():
    """首页，重定向到登录页面"""
    return redirect(url_for('login'))


@app.route('/login')
def login():
    """登录页面，启动OIDC授权流程"""
    logger.info('=== Login Page Access ===')
    logger.info('Session check', {
        'has_user': 'user' in session,
        'has_oidc_config': 'oidc_config' in session,
    })
    
    # 检查用户是否已登录
    if 'user' in session:
        logger.info('User already logged in, redirecting to profile')
        return redirect(url_for('profile'))
    
    try:
        oidc_config = get_oidc_config()
        
        # 获取OIDC配置（使用缓存）
        use_cache = OIDC_CONFIG.get('use_cache', True)
        discovery_config = oidc_config.fetch_discovery_config(use_cache)
        
        logger.info('OIDC Discovery Config fetched successfully', {
            'issuer': oidc_config.get_issuer(),
            'authorization_endpoint': oidc_config.get_authorization_endpoint(),
            'token_endpoint': oidc_config.get_token_endpoint(),
            'userinfo_endpoint': oidc_config.get_userinfo_endpoint(),
        })
        
        # 保存OIDC配置到会话，供callback使用
        session['oidc_config'] = {
            'issuer': oidc_config.get_issuer(),
            'client_id': oidc_config.get_client_id(),
            'client_secret': oidc_config.get_client_secret(),
            'redirect_uri': oidc_config.get_redirect_uri(),
            'scope': oidc_config.get_scope(),
        }
        
        logger.log_oidc_config(session['oidc_config'])
        
    except Exception as e:
        logger.error('Failed to fetch OIDC configuration', {
            'exception': str(e),
        })
        return render_error(f'获取OIDC配置失败: {str(e)}')
    
    # 生成随机state参数（用于防止CSRF攻击）
    state = secrets.token_hex(16)
    session['oauth_state'] = state
    
    # 生成随机nonce参数（用于防止重放攻击）
    nonce = secrets.token_hex(16)
    session['oauth_nonce'] = nonce
    
    logger.info('Generated security parameters', {
        'state': state,
        'nonce': nonce,
    })
    
    # 构建授权URL
    params = {
        'response_type': OIDC_CONFIG['response_type'],
        'client_id': oidc_config.get_client_id(),
        'redirect_uri': oidc_config.get_redirect_uri(),
        'scope': oidc_config.get_scope(),
        'state': state,
        'nonce': nonce,
    }
    
    auth_url = oidc_config.get_authorization_endpoint() + '?' + urlencode(params)
    
    logger.info('Authorization URL generated', {
        'auth_url': auth_url,
        'params': params,
    })
    
    # 渲染登录页面
    return render_template_string('''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>登录 - {{ config['app']['name'] }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        
        .login-container {
            background: white;
            border-radius: 12px;
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.2);
            padding: 40px;
            max-width: 400px;
            width: 100%;
            text-align: center;
        }
        
        .logo {
            width: 80px;
            height: 80px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            border-radius: 50%;
            margin: 0 auto 20px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 36px;
            color: white;
        }
        
        h1 {
            color: #333;
            margin-bottom: 10px;
            font-size: 24px;
        }
        
        .subtitle {
            color: #666;
            margin-bottom: 30px;
            font-size: 14px;
        }
        
        .login-btn {
            display: inline-block;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            text-decoration: none;
            padding: 14px 32px;
            border-radius: 8px;
            font-size: 16px;
            font-weight: 600;
            transition: transform 0.2s, box-shadow 0.2s;
            border: none;
            cursor: pointer;
            width: 100%;
        }
        
        .login-btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 20px rgba(102, 126, 234, 0.4);
        }
        
        .login-btn:active {
            transform: translateY(0);
        }
        
        .features {
            margin-top: 30px;
            text-align: left;
        }
        
        .feature {
            display: flex;
            align-items: center;
            margin-bottom: 12px;
            color: #555;
            font-size: 14px;
        }
        
        .feature-icon {
            width: 20px;
            height: 20px;
            background: #e8f5e9;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-right: 10px;
            color: #4caf50;
            font-size: 12px;
        }
        
        .footer {
            margin-top: 30px;
            color: #999;
            font-size: 12px;
        }
        
        .provider-info {
            margin-top: 20px;
            padding: 15px;
            background: #f8f9fa;
            border-radius: 8px;
            font-size: 12px;
            color: #666;
        }
        
        .provider-info strong {
            color: #333;
        }
        
        .debug-link {
            margin-top: 15px;
        }
        
        .debug-link a {
            color: #999;
            text-decoration: none;
            font-size: 12px;
        }
        
        .debug-link a:hover {
            color: #667eea;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">🔐</div>
        <h1>欢迎登录</h1>
        <p class="subtitle">使用OIDC协议安全登录</p>
        
        <a href="{{ auth_url }}" class="login-btn">
            使用OIDC登录
        </a>
        
        <div class="features">
            <div class="feature">
                <span class="feature-icon">✓</span>
                <span>安全的身份验证</span>
            </div>
            <div class="feature">
                <span class="feature-icon">✓</span>
                <span>标准OIDC协议</span>
            </div>
            <div class="feature">
                <span class="feature-icon">✓</span>
                <span>单点登录支持</span>
            </div>
        </div>
        
        <div class="provider-info">
            <strong>身份提供商:</strong> {{ oidc_config.get_issuer() }}<br>
            <strong>配置来源:</strong> Well-Known URL
        </div>
        
        <div class="debug-link">
            <a href="/view_logs">📋 查看日志</a>
        </div>
        
        <div class="footer">
            {{ config['app']['name'] }}
        </div>
    </div>
</body>
</html>
''', auth_url=auth_url, oidc_config=oidc_config, config={'app': APP_CONFIG})


@app.route('/callback')
def callback():
    """OIDC回调处理页面"""
    logger.info('=== Callback Start ===')
    logger.info('Request Method', {'method': request.method})
    logger.info('GET Parameters', dict(request.args))
    
    # 检查是否有错误参数
    if 'error' in request.args:
        error = request.args.get('error')
        error_description = request.args.get('error_description', '未知错误')
        error_uri = request.args.get('error_uri', '')
        
        logger.error('OIDC Provider returned error', {
            'error': error,
            'error_description': error_description,
            'error_uri': error_uri,
        })
        
        return render_error(f"OIDC提供商返回错误: {error} - {error_description}", {
            'error': error,
            'error_description': error_description,
            'error_uri': error_uri,
        })
    
    # 检查是否有授权码
    if 'code' not in request.args:
        logger.error('No authorization code received')
        return render_error('未收到授权码')
    
    # 验证state参数（防止CSRF攻击）
    received_state = request.args.get('state', '')
    expected_state = session.get('oauth_state', '')
    
    if received_state != expected_state:
        logger.error('State parameter validation failed', {
            'received_state': received_state,
            'expected_state': expected_state,
        })
        return render_error('State参数验证失败，可能存在CSRF攻击', {
            'received_state': received_state,
            'expected_state': expected_state,
        })
    
    # 获取授权码
    code = request.args.get('code')
    logger.info('Authorization code received', {'code_length': len(code)})
    
    # 从会话中获取OIDC配置
    if 'oidc_config' not in session:
        logger.error('Session expired or missing oidc_config')
        return render_error('会话已过期，请重新登录')
    
    oidc_config_data = session['oidc_config']
    logger.log_oidc_config(oidc_config_data)
    
    try:
        oidc_config = get_oidc_config()
        
        # 获取OIDC配置
        use_cache = OIDC_CONFIG.get('use_cache', True)
        discovery_config = oidc_config.fetch_discovery_config(use_cache)
        
        logger.info('OIDC Discovery Config fetched', {
            'authorization_endpoint': oidc_config.get_authorization_endpoint(),
            'token_endpoint': oidc_config.get_token_endpoint(),
            'userinfo_endpoint': oidc_config.get_userinfo_endpoint(),
        })
        
    except Exception as e:
        logger.error('Failed to fetch OIDC configuration', {
            'exception': str(e),
        })
        return render_error(f'获取OIDC配置失败: {str(e)}', {
            'exception': str(e),
        }, 500)
    
    # 准备token请求参数
    token_params = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': oidc_config.get_redirect_uri(),
        'client_id': oidc_config.get_client_id(),
        'client_secret': oidc_config.get_client_secret(),
    }
    
    logger.info('Preparing token request', {
        'token_endpoint': oidc_config.get_token_endpoint(),
        'grant_type': token_params['grant_type'],
        'redirect_uri': token_params['redirect_uri'],
        'client_id': token_params['client_id'],
        'client_secret_length': len(token_params['client_secret']),
        'code_length': len(token_params['code']),
    })
    
    # 发送POST请求获取token
    token_endpoint = oidc_config.get_token_endpoint()
    
    try:
        logger.log_http_request(token_endpoint, 'POST', {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': 'application/json',
        }, urlencode(token_params))
        
        response = requests.post(
            token_endpoint,
            data=token_params,
            headers={
                'Content-Type': 'application/x-www-form-urlencoded',
                'Accept': 'application/json',
            },
            timeout=30,
            verify=True
        )
        http_code = response.status_code
        response_data = response.text
        
        logger.log_http_response(http_code, response_data, {
            'url': token_endpoint,
            'method': 'POST',
        })
        
    except requests.RequestException as e:
        logger.error('cURL error during token request', {
            'error': str(e),
        })
        return render_error(f'请求token时发生网络错误: {str(e)}', {
            'curl_error': str(e),
        }, 500)
    
    logger.info('Token response received', {
        'http_code': http_code,
        'response_length': len(response_data),
    })
    
    if http_code != 200:
        logger.error('Token request failed with non-200 status', {
            'http_code': http_code,
            'response': response_data,
        })
        
        # 尝试解析错误响应
        try:
            error_response = response.json()
            error_message = f"获取token失败，HTTP状态码: {http_code} - {json.dumps(error_response, ensure_ascii=False)}"
            debug_info = {
                'http_code': http_code,
                'response': response_data,
                'parsed_error': error_response,
            }
        except json.JSONDecodeError:
            error_message = f"获取token失败，HTTP状态码: {http_code}"
            debug_info = {
                'http_code': http_code,
                'response': response_data,
            }
        
        return render_error(error_message, debug_info, http_code)
    
    try:
        token_data = response.json()
    except json.JSONDecodeError as e:
        logger.error('Failed to parse token response', {
            'json_error': str(e),
            'response': response_data,
        })
        return render_error(f'解析token响应失败: {str(e)}', {
            'json_error': str(e),
            'response': response_data,
        }, 500)
    
    # 检查是否成功获取token
    if 'access_token' not in token_data:
        logger.error('No access_token in response', {
            'token_data': token_data,
        })
        return render_error(f'未收到access_token: {response_data}', {
            'token_data': token_data,
        }, 500)
    
    logger.log_token_info(token_data)
    
    # 保存token到会话
    session['access_token'] = token_data['access_token']
    if 'id_token' in token_data:
        session['id_token'] = token_data['id_token']
    if 'refresh_token' in token_data:
        session['refresh_token'] = token_data['refresh_token']
    if 'expires_in' in token_data:
        from time import time
        session['token_expires'] = int(time()) + token_data['expires_in']
    
    # 校验并解析ID Token（如果存在）：必须验签，未通过校验的 claims 一律不使用
    user_info = {}
    if 'id_token' in token_data:
        try:
            id_token_claims = verify_id_token(
                token_data['id_token'],
                oidc_config.get_client_id(),
                oidc_config.get_issuer(),
                oidc_config.get_jwks_uri(),
                session.get('oauth_nonce'),
            )
        except ValueError as e:
            logger.error('ID Token verification failed', {
                'error': str(e),
            })
            return render_error(f'ID Token 校验失败: {str(e)}', {
                'error': str(e),
            }, 401)
        user_info = id_token_claims
        logger.info('ID Token verified', {
            'sub': user_info.get('sub', 'N/A'),
            'iss': user_info.get('iss', 'N/A'),
            'aud': user_info.get('aud', 'N/A'),
        })
    
    # 获取用户信息
    userinfo_endpoint = oidc_config.get_userinfo_endpoint()
    logger.info('Fetching user info', {'endpoint': userinfo_endpoint})
    
    try:
        logger.log_http_request(userinfo_endpoint, 'GET', {
            'Authorization': f'Bearer {token_data["access_token"][:20]}...',
            'Accept': 'application/json',
        })
        
        user_response = requests.get(
            userinfo_endpoint,
            headers={
                'Authorization': f'Bearer {token_data["access_token"]}',
                'Accept': 'application/json',
            },
            timeout=30,
            verify=True
        )
        user_http_code = user_response.status_code
        user_response_data = user_response.text
        
        logger.log_http_response(user_http_code, user_response_data, {
            'url': userinfo_endpoint,
            'method': 'GET',
        })
        
        if user_http_code == 200:
            user_data = user_response.json()
            if user_data:
                # 合并用户信息（userinfo端点的信息优先）
                user_info.update(user_data)
                logger.log_user_info(user_info)
                
    except requests.RequestException as e:
        logger.warning('Failed to fetch user info', {
            'error': str(e),
        })
    
    # 保存用户信息到会话
    session['user'] = user_info
    
    # 清理临时会话数据
    session.pop('oauth_state', None)
    session.pop('oauth_nonce', None)
    session.pop('oidc_config', None)
    
    logger.info('=== Callback Success ===')
    
    # 重定向到用户信息页面
    return redirect(url_for('profile'))


@app.route('/profile')
def profile():
    """用户信息展示页面"""
    # 检查用户是否已登录
    if 'user' not in session:
        return redirect(url_for('login'))
    
    user = session['user']
    
    def get_display_name(user):
        """获取显示名称"""
        if 'name' in user:
            return user['name']
        if 'given_name' in user and 'family_name' in user:
            return f"{user['given_name']} {user['family_name']}"
        if 'nickname' in user:
            return user['nickname']
        if 'preferred_username' in user:
            return user['preferred_username']
        if 'email' in user:
            return user['email']
        return '未知用户'
    
    def get_email(user):
        """获取邮箱"""
        return user.get('email', '未提供')
    
    def get_user_id(user):
        """获取用户ID"""
        if 'sub' in user:
            return user['sub']
        if 'user_id' in user:
            return user['user_id']
        if 'id' in user:
            return user['id']
        return '未知'
    
    def get_avatar_url(user):
        """获取头像URL"""
        return user.get('picture') or user.get('avatar_url')
    
    def format_timestamp(timestamp):
        """格式化时间戳"""
        from datetime import datetime
        if isinstance(timestamp, (int, float)):
            return datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')
        return str(timestamp)
    
    display_name = get_display_name(user)
    email = get_email(user)
    user_id = get_user_id(user)
    avatar_url = get_avatar_url(user)
    
    # 准备用户信息标签
    labels = {
        'sub': '用户唯一标识',
        'name': '姓名',
        'given_name': '名',
        'family_name': '姓',
        'nickname': '昵称',
        'preferred_username': '首选用户名',
        'email': '邮箱',
        'email_verified': '邮箱已验证',
        'phone_number': '电话号码',
        'phone_number_verified': '电话已验证',
        'address': '地址',
        'locale': '语言/地区',
        'zoneinfo': '时区',
        'updated_at': '更新时间',
        'birthdate': '生日',
        'gender': '性别',
        'website': '网站',
        'picture': '头像URL',
        'profile': '个人资料URL',
    }
    
    # 准备用户信息项
    user_items = []
    for key, label in labels.items():
        if key in user:
            value = user[key]
            if isinstance(value, bool):
                value = '是' if value else '否'
            elif isinstance(value, list):
                value = json.dumps(value, ensure_ascii=False)
            elif key == 'updated_at' and isinstance(value, (int, float)):
                value = format_timestamp(value)
            user_items.append({
                'label': label,
                'key': key,
                'value': value,
            })
    
    # 准备额外的声明
    extra_claims = []
    for key, value in user.items():
        if key not in labels:
            if isinstance(value, bool):
                display_value = '是' if value else '否'
            elif isinstance(value, list):
                display_value = json.dumps(value, ensure_ascii=False)
            elif isinstance(value, (int, float)):
                display_value = str(value)
            else:
                display_value = str(value)
            extra_claims.append({
                'key': key,
                'value': display_value,
            })
    
    # Token信息
    has_id_token = 'id_token' in session
    has_refresh_token = 'refresh_token' in session
    token_expires = session.get('token_expires')
    
    return render_template_string('''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>用户信息 - {{ config['app']['name'] }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #f5f7fa;
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 900px;
            margin: 0 auto;
        }
        
        .header {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 30px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        
        .header h1 {
            color: #333;
            font-size: 24px;
        }
        
        .logout-btn {
            background: #f44336;
            color: white;
            text-decoration: none;
            padding: 10px 20px;
            border-radius: 6px;
            font-size: 14px;
            transition: background 0.2s;
        }
        
        .logout-btn:hover {
            background: #d32f2f;
        }
        
        .profile-card {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 40px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 30px;
        }
        
        .avatar {
            width: 120px;
            height: 120px;
            border-radius: 50%;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 48px;
            color: white;
            flex-shrink: 0;
            overflow: hidden;
        }
        
        .avatar img {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }
        
        .profile-info h2 {
            color: #333;
            font-size: 28px;
            margin-bottom: 8px;
        }
        
        .profile-info .email {
            color: #666;
            font-size: 16px;
            margin-bottom: 4px;
        }
        
        .profile-info .user-id {
            color: #999;
            font-size: 14px;
        }
        
        .info-section {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 30px;
            margin-bottom: 20px;
        }
        
        .info-section h3 {
            color: #333;
            font-size: 20px;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }
        
        .info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
            gap: 20px;
        }
        
        .info-item {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
        }
        
        .info-label {
            color: #666;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 5px;
        }
        
        .info-value {
            color: #333;
            font-size: 14px;
            word-break: break-word;
        }
        
        .info-value.empty {
            color: #999;
            font-style: italic;
        }
        
        .token-section {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 30px;
        }
        
        .token-section h3 {
            color: #333;
            font-size: 20px;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }
        
        .token-info {
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
        }
        
        .token-badge {
            background: #e3f2fd;
            color: #1976d2;
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 14px;
        }
        
        .token-badge.warning {
            background: #fff3e0;
            color: #f57c00;
        }
        
        @media (max-width: 768px) {
            .profile-card {
                flex-direction: column;
                text-align: center;
            }
            
            .header {
                flex-direction: column;
                gap: 15px;
                text-align: center;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>👤 用户信息</h1>
            <a href="/logout" class="logout-btn">退出登录</a>
        </div>
        
        <div class="profile-card">
            <div class="avatar">
                {% if avatar_url %}
                    <img src="{{ avatar_url }}" alt="头像">
                {% else %}
                    👤
                {% endif %}
            </div>
            <div class="profile-info">
                <h2>{{ display_name }}</h2>
                <p class="email">📧 {{ email }}</p>
                <p class="user-id">ID: {{ user_id }}</p>
            </div>
        </div>
        
        <div class="info-section">
            <h3>📋 用户详细信息</h3>
            <div class="info-grid">
                {% for item in user_items %}
                <div class="info-item">
                    <div class="info-label">{{ item['label'] }}</div>
                    <div class="info-value">{{ item['value'] }}</div>
                </div>
                {% endfor %}
            </div>
        </div>
        
        {% if extra_claims %}
        <div class="info-section">
            <h3>🔧 OIDC 声明 (Claims)</h3>
            <div class="info-grid">
                {% for claim in extra_claims %}
                <div class="info-item">
                    <div class="info-label">{{ claim['key'] }}</div>
                    <div class="info-value">{{ claim['value'] }}</div>
                </div>
                {% endfor %}
            </div>
        </div>
        {% endif %}
        
        <div class="token-section">
            <h3>🔑 Token 信息</h3>
            <div class="token-info">
                <div class="token-badge">
                    ✓ Access Token: 已获取
                </div>
                {% if has_id_token %}
                    <div class="token-badge">
                        ✓ ID Token: 已获取
                    </div>
                {% endif %}
                {% if has_refresh_token %}
                    <div class="token-badge">
                        ✓ Refresh Token: 已获取
                    </div>
                {% endif %}
                {% if token_expires %}
                    <div class="token-badge warning">
                        ⏰ 过期时间: {{ token_expires }}
                    </div>
                {% endif %}
            </div>
        </div>
    </div>
</body>
</html>
''', display_name=display_name, email=email, user_id=user_id, 
       avatar_url=avatar_url, user_items=user_items, 
       extra_claims=extra_claims, has_id_token=has_id_token,
       has_refresh_token=has_refresh_token, token_expires=token_expires,
       config={'app': APP_CONFIG})


@app.route('/logout')
def logout():
    """注销页面"""
    # 清除所有会话变量
    session.clear()
    
    logger.info('User logged out')
    
    # 重定向到登录页面
    return redirect(url_for('login'))


@app.route('/view_logs')
def view_logs():
    """日志查看页面"""
    # 获取日志统计
    log_stats = logger.get_stats()
    
    # 获取显示行数
    recent_lines = request.args.get('lines', 100, type=int)
    recent_lines = max(10, min(500, recent_lines))
    
    # 读取日志
    recent_logs = logger.read_recent(recent_lines)
    
    # 解析日志行
    def parse_log_line(line):
        import re
        pattern = r'\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[(\w+)\] (.+)'
        match = re.match(pattern, line.strip())
        if match:
            return {
                'timestamp': match.group(1),
                'level': match.group(2),
                'message': match.group(3),
            }
        return None
    
    # 格式化日志显示
    log_lines = []
    for line in recent_logs.strip().split('\n'):
        if not line.strip():
            continue
        parsed = parse_log_line(line)
        if parsed:
            log_lines.append(parsed)
        else:
            log_lines.append({
                'raw': line,
            })
    
    # 检查用户是否已登录
    is_logged_in = 'user' in session
    
    return render_template_string('''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>日志查看 - {{ config['app']['name'] }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #f5f7fa;
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        
        .header {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 30px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 15px;
        }
        
        .header h1 {
            color: #333;
            font-size: 24px;
        }
        
        .header-actions {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }
        
        .btn {
            padding: 10px 20px;
            border-radius: 6px;
            text-decoration: none;
            font-size: 14px;
            cursor: pointer;
            border: none;
            transition: background 0.2s;
        }
        
        .btn-primary {
            background: #667eea;
            color: white;
        }
        
        .btn-primary:hover {
            background: #5568d3;
        }
        
        .btn-danger {
            background: #f44336;
            color: white;
        }
        
        .btn-danger:hover {
            background: #d32f2f;
        }
        
        .stats {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 20px;
            margin-bottom: 20px;
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
        }
        
        .stat-item {
            text-align: center;
            padding: 15px;
            border-radius: 8px;
            background: #f8f9fa;
        }
        
        .stat-item.error {
            background: #ffebee;
        }
        
        .stat-item.warning {
            background: #fff3e0;
        }
        
        .stat-item.info {
            background: #e3f2fd;
        }
        
        .stat-item.debug {
            background: #f5f5f5;
        }
        
        .stat-value {
            font-size: 32px;
            font-weight: bold;
            color: #333;
        }
        
        .stat-label {
            color: #666;
            font-size: 14px;
            margin-top: 5px;
        }
        
        .log-container {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 20px;
            margin-bottom: 20px;
        }
        
        .log-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 15px;
            flex-wrap: wrap;
            gap: 10px;
        }
        
        .log-header h3 {
            color: #333;
            font-size: 18px;
        }
        
        .log-controls {
            display: flex;
            gap: 10px;
            align-items: center;
        }
        
        .log-controls select {
            padding: 8px 12px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 14px;
        }
        
        .log-content {
            background: #1e1e1e;
            border-radius: 8px;
            padding: 15px;
            max-height: 600px;
            overflow-y: auto;
            font-family: 'Courier New', monospace;
            font-size: 13px;
        }
        
        .log-line {
            padding: 5px 0;
            border-bottom: 1px solid #333;
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }
        
        .log-timestamp {
            color: #888;
            min-width: 180px;
        }
        
        .log-level {
            color: white;
            padding: 2px 8px;
            border-radius: 3px;
            font-size: 11px;
            font-weight: bold;
            min-width: 60px;
            text-align: center;
        }
        
        .log-message {
            color: #e0e0e0;
            flex: 1;
            word-break: break-word;
        }
        
        .log-error .log-message {
            color: #ff6b6b;
        }
        
        .log-warning .log-message {
            color: #ffd93d;
        }
        
        .log-info .log-message {
            color: #6bcb77;
        }
        
        .log-debug .log-message {
            color: #888;
        }
        
        .log-raw {
            color: #888;
        }
        
        .no-logs {
            text-align: center;
            padding: 40px;
            color: #999;
        }
        
        .troubleshooting {
            background: white;
            border-radius: 12px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.05);
            padding: 20px;
        }
        
        .troubleshooting h3 {
            color: #333;
            font-size: 18px;
            margin-bottom: 15px;
        }
        
        .troubleshooting ul {
            list-style: none;
            padding: 0;
        }
        
        .troubleshooting li {
            padding: 10px 0;
            border-bottom: 1px solid #eee;
            color: #555;
        }
        
        .troubleshooting li:last-child {
            border-bottom: none;
        }
        
        .troubleshooting strong {
            color: #333;
        }
        
        @media (max-width: 768px) {
            .header {
                flex-direction: column;
                text-align: center;
            }
            
            .header-actions {
                justify-content: center;
            }
            
            .stats {
                grid-template-columns: repeat(2, 1fr);
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📋 日志查看</h1>
            <div class="header-actions">
                <a href="/login" class="btn btn-primary">返回登录</a>
                {% if is_logged_in %}
                    <a href="/profile" class="btn btn-primary">用户信息</a>
                {% endif %}
            </div>
        </div>
        
        <div class="stats">
            <div class="stat-item {% if log_stats['ERROR'] > 0 %}error{% endif %}">
                <div class="stat-value">{{ log_stats['ERROR'] }}</div>
                <div class="stat-label">错误</div>
            </div>
            <div class="stat-item {% if log_stats['WARNING'] > 0 %}warning{% endif %}">
                <div class="stat-value">{{ log_stats['WARNING'] }}</div>
                <div class="stat-label">警告</div>
            </div>
            <div class="stat-item info">
                <div class="stat-value">{{ log_stats['INFO'] }}</div>
                <div class="stat-label">信息</div>
            </div>
            <div class="stat-item debug">
                <div class="stat-value">{{ log_stats['DEBUG'] }}</div>
                <div class="stat-label">调试</div>
            </div>
            <div class="stat-item">
                <div class="stat-value">{{ log_stats['total'] }}</div>
                <div class="stat-label">总计</div>
            </div>
        </div>
        
        <div class="log-container">
            <div class="log-header">
                <h3>最近日志</h3>
                <div class="log-controls">
                    <label>显示行数:</label>
                    <select onchange="location.href='?lines=' + this.value">
                        <option value="50" {% if recent_lines == 50 %}selected{% endif %}>50</option>
                        <option value="100" {% if recent_lines == 100 %}selected{% endif %}>100</option>
                        <option value="200" {% if recent_lines == 200 %}selected{% endif %}>200</option>
                        <option value="500" {% if recent_lines == 500 %}selected{% endif %}>500</option>
                    </select>
                </div>
            </div>
            <div class="log-content">
                {% if not log_lines %}
                    <div class="no-logs">暂无日志记录</div>
                {% else %}
                    {% for line in log_lines %}
                        {% if line['raw'] %}
                            <div class="log-line log-raw">{{ line['raw'] }}</div>
                        {% else %}
                            {% set level_class = line['level']|lower %}
                            <div class="log-line log-{{ level_class }}">
                                <span class="log-timestamp">{{ line['timestamp'] }}</span>
                                <span class="log-level" style="background-color: {% if level_class == 'info' %}#2196f3{% elif level_class == 'warning' %}#ff9800{% elif level_class == 'error' %}#f44336{% else %}#9e9e9e{% endif %};">{{ line['level'] }}</span>
                                <span class="log-message">{{ line['message'] }}</span>
                            </div>
                        {% endif %}
                    {% endfor %}
                {% endif %}
            </div>
        </div>
        
        <div class="troubleshooting">
            <h3>🔧 常见问题排查</h3>
            <ul>
                <li><strong>HTTP 401 错误:</strong> 通常表示客户端ID或密钥不正确，请检查config.py中的配置</li>
                <li><strong>HTTP 400 错误:</strong> 可能是redirect_uri不匹配，请确保与OIDC提供商注册的地址一致</li>
                <li><strong>State参数验证失败:</strong> 可能是会话过期或CSRF攻击，请重新登录</li>
                <li><strong>未收到授权码:</strong> 检查OIDC提供商是否正确返回授权码</li>
                <li><strong>配置获取失败:</strong> 检查issuer URL是否正确，网络连接是否正常</li>
                <li><strong>日志文件位置:</strong> {{ log_file }}</li>
            </ul>
        </div>
    </div>
</body>
</html>
''', log_stats=log_stats, recent_lines=recent_lines, 
       log_lines=log_lines, is_logged_in=is_logged_in,
       log_file=logger.get_log_file(), config={'app': APP_CONFIG})


if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=APP_CONFIG.get('debug', True)
    )
