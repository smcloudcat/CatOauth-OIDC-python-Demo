# -*- coding: utf-8 -*-
"""CatOauth OAuth2 / OIDC 对接 SDK 示例（Python 3.8+ / Flask）

安装依赖：
    pip install flask requests
    # 可选：验证 ID Token 签名时需要
    pip install "pyjwt[crypto]"

运行：
    set CATOAUTH_CLIENT_ID=demo
    set CATOAUTH_REDIRECT_URI=http://127.0.0.1:8000/callback
    set CATOAUTH_CLIENT_SECRET=your-client-secret   （可选，服务端配置了密钥时必填）
    python python_flask_demo.py

对接须知（CatOauth 当前策略）：
1. 公共客户端：未配置 client_secret，token_endpoint_auth_method=none，
   因此令牌请求表单里必须带 client_id。
2. 机密客户端：服务端为该 client_id 配置密钥后，本示例需设置 CATOAUTH_CLIENT_SECRET，
   默认使用 client_secret_basic（可设 CATOAUTH_TOKEN_AUTH_METHOD=client_secret_post）。
3. 灰度 enforce（正式）模式下，所有客户端都必须配置密钥、client_id 必须已登记，
   且 redirect_uri 与登记值完全一致（区分大小写与末尾斜杠）。
4. 推荐始终使用 PKCE（S256）；被标记 force_pkce=1 的客户端强制要求 PKCE。
5. scope：openid profile email username avatar
   - /oidc/userinfo -> sub / name / preferred_username / picture / email / email_verified
   - /api/me        -> id / username / nickname / email / avatar
"""
import base64
import hashlib
import os
import secrets
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote, urlencode

import requests
from flask import Flask, jsonify, redirect, request, session, url_for

DEFAULT_ISSUER = 'https://oauth.lwcat.cn'


class CatOAuthClient:
    """CatOauth 客户端封装：授权、换取令牌、拉取用户信息、校验 ID Token"""

    def __init__(self, client_id: str, redirect_uri: str,
                 issuer: str = DEFAULT_ISSUER,
                 scope: str = 'openid profile email',
                 client_secret: Optional[str] = None,
                 token_auth_method: str = 'client_secret_basic'):
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.issuer = issuer.rstrip('/')
        self.scope = scope
        # 未配置密钥 -> 公共客户端；配置后按机密客户端认证
        self.client_secret = client_secret or None
        self.token_auth_method = token_auth_method or 'client_secret_basic'

    # ------------------------------------------------------------------
    # PKCE（RFC 7636）
    # ------------------------------------------------------------------
    @staticmethod
    def create_pkce_pair() -> Tuple[str, str]:
        """返回 (code_verifier, code_challenge)，固定使用 S256"""
        verifier = secrets.token_urlsafe(64)[:96]
        digest = hashlib.sha256(verifier.encode('ascii')).digest()
        challenge = base64.urlsafe_b64encode(digest).decode('ascii').rstrip('=')
        return verifier, challenge

    # ------------------------------------------------------------------
    # 1. 拼接授权地址
    # ------------------------------------------------------------------
    def build_authorize_url(self, state: str, code_challenge: str,
                            extra_params: Optional[Dict[str, str]] = None) -> str:
        params = {
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': self.redirect_uri,
            'scope': self.scope,
            'state': state,
            'code_challenge': code_challenge,
            'code_challenge_method': 'S256',
        }
        if extra_params:
            params.update(extra_params)
        return '%s/oauth/authorize?%s' % (self.issuer, urlencode(params))

    # ------------------------------------------------------------------
    # 2. 授权码换令牌（公共客户端 / 机密客户端自动切换）
    # ------------------------------------------------------------------
    def exchange_code(self, code: str, code_verifier: str) -> Dict[str, Any]:
        data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': self.redirect_uri,
            'code_verifier': code_verifier,
        }
        headers = {'Accept': 'application/json'}
        if not self.client_secret:
            data['client_id'] = self.client_id   # 公共客户端必填
        elif self.token_auth_method == 'client_secret_post':
            data['client_id'] = self.client_id
            data['client_secret'] = self.client_secret
        else:
            # RFC 6749 §2.3.1：client_id / client_secret 先做 URL 编码再拼 Basic
            raw = '%s:%s' % (quote(self.client_id, safe=''),
                             quote(self.client_secret, safe=''))
            headers['Authorization'] = 'Basic ' + base64.b64encode(
                raw.encode('utf-8')).decode('ascii')
        resp = requests.post('%s/oauth/token' % self.issuer, data=data,
                             headers=headers, timeout=15)
        payload = resp.json()
        if resp.status_code != 200 or 'access_token' not in payload:
            raise RuntimeError('换取令牌失败: %s %s' % (resp.status_code, payload))
        return payload

    # ------------------------------------------------------------------
    # 3. 获取用户信息
    # ------------------------------------------------------------------
    def get_userinfo(self, access_token: str) -> Dict[str, Any]:
        """OIDC 标准 UserInfo（返回 sub / name / preferred_username / picture / email）"""
        resp = requests.get('%s/oidc/userinfo' % self.issuer,
                            headers={'Authorization': 'Bearer ' + access_token},
                            timeout=15)
        if resp.status_code != 200:
            raise RuntimeError('获取 UserInfo 失败: %s %s' % (resp.status_code, resp.text))
        return resp.json()

    def get_api_me(self, access_token: str) -> Dict[str, Any]:
        """CatOauth 自有接口（返回 id / username / nickname / email / avatar）"""
        resp = requests.get('%s/api/me' % self.issuer,
                            headers={'Authorization': 'Bearer ' + access_token},
                            timeout=15)
        if resp.status_code != 200:
            raise RuntimeError('获取 /api/me 失败: %s %s' % (resp.status_code, resp.text))
        return resp.json()

    # ------------------------------------------------------------------
    # 4. 校验 ID Token（可选，依赖 PyJWT）
    # ------------------------------------------------------------------
    def verify_id_token(self, id_token: str) -> Dict[str, Any]:
        """按 JWKS 校验签名，并校验 iss / aud / exp"""
        import jwt  # PyJWT
        jwks_client = jwt.PyJWKClient('%s/.well-known/jwks.json' % self.issuer)
        signing_key = jwks_client.get_signing_key_from_jwt(id_token)
        return jwt.decode(
            id_token,
            signing_key.key,
            algorithms=['RS256'],
            audience=self.client_id,
            issuer=self.issuer,
        )


# ----------------------------------------------------------------------
# Flask 演示：/login -> 授权页 -> /callback -> /profile
# ----------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get('DEMO_SECRET_KEY', secrets.token_hex(16))

CLIENT_ID = os.environ.get('CATOAUTH_CLIENT_ID', 'demo')
REDIRECT_URI = os.environ.get('CATOAUTH_REDIRECT_URI',
                              'http://127.0.0.1:8000/callback')
ISSUER = os.environ.get('CATOAUTH_ISSUER', DEFAULT_ISSUER)
CLIENT_SECRET = os.environ.get('CATOAUTH_CLIENT_SECRET') or None
TOKEN_AUTH_METHOD = os.environ.get('CATOAUTH_TOKEN_AUTH_METHOD', 'client_secret_basic')

oauth = CatOAuthClient(CLIENT_ID, REDIRECT_URI, issuer=ISSUER,
                       scope='openid profile email username avatar',
                       client_secret=CLIENT_SECRET,
                       token_auth_method=TOKEN_AUTH_METHOD)


@app.route('/')
def index():
    logged_in = 'access_token' in session
    return ('<h2>CatOauth Python SDK Demo</h2>'
            '<p><a href="/login">使用 CatOauth 登录</a></p>'
            + ('<p><a href="/profile">查看用户信息</a> | <a href="/logout">退出</a></p>'
               if logged_in else ''))


@app.route('/login')
def login():
    state = secrets.token_urlsafe(24)
    verifier, challenge = CatOAuthClient.create_pkce_pair()
    session['oauth_state'] = state
    session['code_verifier'] = verifier
    return redirect(oauth.build_authorize_url(state, challenge))


@app.route('/callback')
def callback():
    error = request.args.get('error')
    if error:
        return jsonify({'error': error,
                        'error_description': request.args.get('error_description')}), 400

    state = request.args.get('state', '')
    expected = session.pop('oauth_state', None)
    if not expected or not secrets.compare_digest(state, expected):
        return jsonify({'error': 'invalid_state'}), 400

    code = request.args.get('code')
    verifier = session.pop('code_verifier', None)
    if not code or not verifier:
        return jsonify({'error': 'missing_code_or_verifier'}), 400

    token = oauth.exchange_code(code, verifier)
    session['access_token'] = token['access_token']
    session['id_token'] = token.get('id_token')

    # ID Token 校验示例（安装了 PyJWT 时可开启）
    # session['id_claims'] = oauth.verify_id_token(token['id_token'])

    return redirect(url_for('profile'))


@app.route('/profile')
def profile():
    access_token = session.get('access_token')
    if not access_token:
        return redirect(url_for('login'))
    return jsonify({
        'userinfo': oauth.get_userinfo(access_token),
        'api_me': oauth.get_api_me(access_token),
    })


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


if __name__ == '__main__':
    # 本地演示默认关闭 debug/reloader，避免后台运行时产生额外子进程
    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', 8000)),
            debug=os.environ.get('FLASK_DEBUG') == '1')
