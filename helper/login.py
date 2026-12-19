#!/usr/bin/env python3
"""Server-side OpenAI login helper for Better CPA.

Reads one JSON object from stdin and writes one JSON object to stdout. Credentials
never appear on the command line or in logs. The helper uses a browser-like HTTP
client plus OpenAI's Sentinel SDK in a sandboxed Node process.
"""
from __future__ import annotations

import html as html_lib
import json
import logging
import os
import re
import sys
import time
import traceback
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# Keep all library logging off stdout; Go reads stdout as a single JSON reply.
logging.basicConfig(stream=sys.stderr, level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

import pyotp
from core import openai_auth as oa
from core.protocol_registration import workspace_id as parse_workspace_id
from core.session import BrowserSession, close_browser_session

AUTH = "https://auth.openai.com"
MFA_PATH_MARKERS = ("/mfa-challenge/", "/mfa")


class AuthError(RuntimeError):
    """An error whose message is safe to show to the plugin user."""


def _text_field(obj, *keys):
    if not isinstance(obj, dict):
        return ""
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _extract_step(payload):
    if not isinstance(payload, dict):
        return {"page_type": "", "continue_url": "", "factor_id": "", "raw": {}}
    page = payload.get("page") if isinstance(payload.get("page"), dict) else {}
    page_type = _text_field(page, "type") or _text_field(payload, "type")
    cont = (
        _text_field(page, "continue_url", "external_url", "redirect_url", "url")
        or _text_field(payload, "continue_url", "external_url", "redirect_url", "url")
    )
    factor = _text_field(payload, "factor_id") or _text_field(page.get("payload"), "factor_id", "id")
    if not factor and "/mfa-challenge/" in cont:
        factor = cont.rstrip("/").rsplit("/", 1)[-1]
    return {"page_type": page_type, "continue_url": cont, "factor_id": factor, "raw": payload}


def _is_password_step(step):
    return step["page_type"] in ("password", "login_password") or "/log-in/password" in (step["continue_url"] or "")


def _is_mfa_step(step):
    path = urllib.parse.urlparse(step["continue_url"] or "").path.lower()
    return step["page_type"] in ("mfa", "mfa_challenge") or path.startswith("/mfa-challenge/")


def _is_email_otp_step(step):
    path = urllib.parse.urlparse(step["continue_url"] or "").path.lower()
    return step["page_type"] in ("email_otp_verification", "email_otp_send", "email_verification") or path.startswith("/email-verification")


def _is_phone_step(step):
    path = urllib.parse.urlparse(step["continue_url"] or "").path.lower()
    return step["page_type"] in ("add_phone", "phone_verification") or path.startswith(("/add-phone", "/phone-verification"))


def _error_code(response):
    try:
        payload = response.json()
    except Exception:
        return ""
    error = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(error, dict):
        value = error.get("code") or ""
    elif isinstance(error, str):
        value = error
    else:
        value = payload.get("code") or payload.get("error_code") if isinstance(payload, dict) else ""
    return str(value or "").strip().lower()[:80]


def _auth_error_for(response):
    code = _error_code(response)
    if any(k in code for k in ("account_deactivated", "account_deleted", "account_banned")):
        return AuthError("OpenAI 账号已停用或删除")
    if any(k in code for k in ("invalid_password", "invalid_credentials", "incorrect_password")):
        return AuthError("邮箱或密码错误，请更新关联凭据")
    if any(k in code for k in ("invalid_code", "invalid_otp", "mfa_invalid")):
        return AuthError("2FA 验证码未通过，请检查关联的 2FA 密钥或服务器时间")
    if any(k in code for k in ("rate_limit", "too_many")):
        return AuthError("OpenAI 请求过于频繁，请稍后重试")
    if response.status_code == 403:
        return AuthError("OpenAI 拒绝了自动登录（HTTP 403），请使用手动授权或配置可用代理")
    if response.status_code == 429:
        return AuthError("OpenAI 请求过于频繁，请稍后重试")
    if response.status_code >= 500:
        return AuthError("OpenAI 服务暂时不可用，请稍后重试")
    if response.status_code in (400, 401, 409):
        return AuthError("OpenAI 拒绝了登录请求，请稍后重试")
    return AuthError(f"OpenAI 登录请求返回 HTTP {response.status_code}")


def _is_callback(url):
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return False
    return p.scheme in ("http", "https") and p.hostname in ("localhost", "127.0.0.1") and p.port == 1455 and p.path == "/auth/callback"


def _resolve(base, raw):
    return urllib.parse.urljoin(base, raw)


def _allowed_next(url):
    if _is_callback(url):
        return True
    p = urllib.parse.urlparse(url)
    return p.scheme == "https" and p.hostname in ("auth.openai.com", "chatgpt.com") and not p.username


def _cache_auth_session(session, response):
    try:
        payload = response.json()
    except Exception:
        return
    if not isinstance(payload, dict):
        return
    value = payload.get("oai-client-auth-session") or payload.get("auth_session") or payload.get("authSession")
    if isinstance(value, str) and value:
        segment = value.split(".", 1)[0]
        try:
            decoded = json.loads(__import__("base64").urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
            if isinstance(decoded, dict):
                session._codex_auth_session_payload = decoded
        except Exception:
            pass
    elif isinstance(value, dict):
        session._codex_auth_session_payload = value


def _post_json(session, path, payload, referer, sentinel="", so=""):
    headers = session.get_auth_headers(referer=referer)
    headers["Accept"] = "application/json"
    if sentinel:
        headers["OpenAI-Sentinel-Token"] = sentinel
    if so:
        headers["OpenAI-Sentinel-SO-Token"] = so
    url = path if path.startswith("https://") else AUTH + path
    response = session.post(url, headers=headers, data=json.dumps(payload, separators=(",", ":")), allow_redirects=False)
    _cache_auth_session(session, response)
    return response


def _sentinel_bundle(session, flow):
    challenge = oa.request_sentinel_token(session, flow)
    token, so = oa.build_sentinel_header(session, challenge, flow)
    # Only send the session-observer header when the challenge explicitly asks
    # for it. This matches the real browser: email continue sends SO, while
    # password verification sends only the primary Sentinel token.
    required = isinstance(challenge.get("so"), dict) and bool(challenge.get("so", {}).get("required"))
    return token, (so if required else "")


def _bootstrap(session, auth_url):
    current = auth_url
    for hop in range(16):
        if _is_callback(current):
            return current
        if not _allowed_next(current):
            raise AuthError("OpenAI 登录重定向到了不受信任的地址")
        referer = "" if hop == 0 else AUTH + "/"
        response = session.get(
            current,
            headers=session.get_auth_navigate_headers(referer=referer, user_initiated=hop == 0),
            allow_redirects=False,
        )
        location = response.headers.get("location") or response.headers.get("Location") or ""
        if response.status_code in (301, 302, 303, 307, 308) and location:
            current = _resolve(current, location)
            continue
        if response.status_code == 403:
            raise AuthError("OpenAI 拒绝了自动登录（HTTP 403），请使用手动授权或配置可用代理")
        if response.status_code == 429:
            raise AuthError("OpenAI 请求过于频繁，请稍后重试")
        if response.status_code != 200:
            raise AuthError(f"OpenAI 登录页返回 HTTP {response.status_code}")
        return ""
    raise AuthError("OpenAI 登录重定向次数过多")


def _submit_email(session, email):
    token, so = _sentinel_bundle(session, "authorize_continue")
    response = _post_json(
        session,
        "/api/accounts/authorize/continue",
        {"username": {"kind": "email", "value": email}},
        AUTH + "/",
        token,
        so,
    )
    if response.status_code not in (200, 204):
        raise _auth_error_for(response)
    if _error_code(response):
        raise _auth_error_for(response)
    try:
        return response.json()
    except Exception:
        raise AuthError("OpenAI 提交邮箱后返回了无法解析的响应")


def _password_verify(session, password):
    token, so = _sentinel_bundle(session, "password_verify")
    response = _post_json(session, "/api/accounts/password/verify", {"password": password}, AUTH + "/", token, so)
    if response.status_code != 200:
        raise _auth_error_for(response)
    if _error_code(response):
        raise _auth_error_for(response)
    try:
        return response.json()
    except Exception:
        raise AuthError("OpenAI 密码验证后返回了无法解析的响应")


def _totp_code(secret):
    now = time.time()
    remaining = 30 - (now % 30)
    if remaining < 2.5:
        time.sleep(remaining + 0.4)
    try:
        code = pyotp.TOTP(secret).now()
    except Exception:
        raise AuthError("无法根据已关联的 2FA 密钥生成验证码")
    if len(code) != 6 or not code.isdigit():
        raise AuthError("2FA 验证码生成失败")
    return code


def _complete_mfa(session, step, secret):
    factor_id = step["factor_id"]
    if not factor_id:
        raise AuthError("OpenAI 要求 2FA，但未返回因子 ID")
    issue = _post_json(
        session,
        "/api/accounts/mfa/issue_challenge",
        {"id": factor_id, "type": "totp", "force_fresh_challenge": False},
        AUTH + "/mfa-challenge",
    )
    if issue.status_code != 200:
        raise _auth_error_for(issue)
    code = _totp_code(secret)
    response = _post_json(
        session,
        "/api/accounts/mfa/verify",
        {"id": factor_id, "type": "totp", "code": code},
        AUTH + "/",
    )
    if response.status_code != 200:
        raise _auth_error_for(response)
    if _error_code(response):
        raise _auth_error_for(response)
    try:
        return response.json()
    except Exception:
        raise AuthError("OpenAI 2FA 验证后返回了无法解析的响应")


def _consent_fields(html):
    text = html or ""
    sid = ""
    agent = "CLIProxyAPI"
    for match in re.finditer(r"<input\b[^>]*>", text, re.IGNORECASE):
        tag = match.group(0)
        name_m = re.search(r'(?:^|\s)name="([^"]+)"', tag, re.IGNORECASE)
        value_m = re.search(r'(?:^|\s)value="([^"]*)"', tag, re.IGNORECASE)
        if not name_m:
            continue
        name = html_lib.unescape(name_m.group(1))
        value = html_lib.unescape(value_m.group(1)) if value_m else ""
        if name == "auth_session_id":
            sid = value
        elif name == "agent_name" and value:
            agent = value
    return sid, agent


def _consent_grant(session, page_url, html):
    auth_session_id, agent_name = _consent_fields(html)
    if not auth_session_id:
        raise AuthError("OpenAI 授权确认页缺少会话标识")
    # The current Auth page validates the session twice before asking the
    # dynamic-agent consent endpoint. Reproduce that sequence with fresh
    # Sentinel bundles so the server sees the same state transitions.
    token = so = ""
    for _ in range(2):
        token, so = _sentinel_bundle(session, "authorize_continue")
        headers = session.get_auth_headers(referer=page_url)
        headers["Accept"] = "application/json"
        headers["OpenAI-Sentinel-Token"] = token
        if so:
            headers["OpenAI-Sentinel-SO-Token"] = so
        dump = session.get(AUTH + "/api/accounts/client_auth_session_dump", headers=headers, allow_redirects=False)
        if dump.status_code not in (200, 204):
            raise _auth_error_for(dump)
    response = _post_json(
        session,
        "/api/accounts/dynamic-agent-clients/consent/grant",
        {"auth_session_id": auth_session_id, "agent_name": agent_name},
        page_url,
        token,
        so,
    )
    if response.status_code not in (200, 201, 204):
        raise _auth_error_for(response)
    if _error_code(response):
        raise _auth_error_for(response)
    try:
        data = response.json()
    except Exception:
        data = {}
    location = response.headers.get("location") or response.headers.get("Location") or ""
    cont = location or _extract_step(data)["continue_url"]
    if not cont:
        raise AuthError("OpenAI 授权确认后未返回继续地址")
    return _resolve(page_url, cont)


def _workspace_select(session, page_url, html):
    wid = parse_workspace_id(session, html)
    if not wid:
        parsed = urllib.parse.urlparse(page_url)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path.startswith("/workspace"):
            wid = (query.get("workspace_id") or query.get("id") or [""])[0]
    if not wid:
        raise AuthError("OpenAI 工作区页面缺少可用工作区")
    response = _post_json(session, "/api/accounts/workspace/select", {"workspace_id": wid}, page_url)
    location = response.headers.get("location") or response.headers.get("Location") or ""
    try:
        data = response.json()
    except Exception:
        data = {}
    if response.status_code not in (200, 201, 204, 301, 302, 303, 307, 308):
        raise _auth_error_for(response)
    if _error_code(response):
        raise _auth_error_for(response)
    cont = location or _extract_step(data)["continue_url"]
    if not cont:
        raise AuthError("OpenAI 选择工作区后未返回继续地址")
    return _resolve(page_url, cont)


def _choose_account(session, page_url, html):
    ids = set(re.findall(r"\bus_[A-Za-z0-9]{16,}\b", html or ""))
    if len(ids) != 1:
        raise AuthError("OpenAI 账号选择页无法确定唯一账号")
    session_id = next(iter(ids))
    response = _post_json(session, "/api/accounts/session/select", {"session_id": session_id}, page_url)
    location = response.headers.get("location") or response.headers.get("Location") or ""
    try:
        data = response.json()
    except Exception:
        data = {}
    if response.status_code in (404, 405):
        headers = session.get_auth_headers(referer=page_url)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers["Accept"] = "application/json, text/html;q=0.9"
        response = session.post(
            AUTH + "/choose-an-account",
            headers=headers,
            data=urllib.parse.urlencode({"intent": "select", "session_id": session_id}),
            allow_redirects=False,
        )
        location = response.headers.get("location") or response.headers.get("Location") or ""
        try:
            data = response.json()
        except Exception:
            data = {}
    if response.status_code not in (200, 201, 204, 302, 303):
        raise _auth_error_for(response)
    cont = location or _extract_step(data)["continue_url"] or page_url
    return _resolve(page_url, cont)


def _follow_redirects_only(session, raw, expected_state):
    current = _resolve(AUTH + '/', raw)
    for _ in range(16):
        if _is_callback(current):
            return _validate_callback(current, expected_state)
        if not _allowed_next(current):
            raise AuthError('OpenAI 登录重定向到了不受信任的地址')
        response = session.get(
            current,
            headers=session.get_auth_navigate_headers(referer=AUTH + '/', user_initiated=True),
            allow_redirects=False,
        )
        location = response.headers.get('location') or response.headers.get('Location') or ''
        if response.status_code in (301, 302, 303, 307, 308) and location:
            current = _resolve(current, location)
            continue
        if response.status_code == 403:
            raise _auth_error_for(response)
        if response.status_code == 429:
            raise _auth_error_for(response)
        if response.status_code != 200:
            raise _auth_error_for(response)
        content_type = (response.headers.get('content-type') or '').lower()
        text = response.text or ''
        if 'application/json' in content_type or text.lstrip().startswith('{'):
            try:
                payload = response.json()
            except Exception:
                payload = {}
            cont = _extract_step(payload)['continue_url']
            if cont:
                current = _resolve(current, cont)
                continue
        path = urllib.parse.urlparse(current).path.rstrip('/') or '/'
        if path == '/sign-in-with-chatgpt/consent' or 'pending_agent_registration_decision' in text:
            current = _consent_grant(session, current, text)
            continue
        if path == '/workspace' or path.startswith(('/workspace/', '/consent/', '/sign-in-with-chatgpt/')):
            current = _workspace_select(session, current, text)
            continue
        if path == '/choose-an-account':
            current = _choose_account(session, current, text)
            continue
        raise AuthError('OpenAI 登录停留在需要人工处理的认证页面：' + path)
    raise AuthError('OpenAI 登录重定向次数过多')


def _advance_to_callback(session, start_url, state):
    current = _resolve(AUTH + '/', start_url)
    referer = AUTH + '/'
    for _ in range(4):
        if _is_callback(current):
            return _validate_callback(current, state)
        if not _allowed_next(current):
            raise AuthError('OpenAI 登录重定向到了不受信任的地址')
        response = session.get(
            current,
            headers=session.get_auth_navigate_headers(referer=referer, user_initiated=True),
            allow_redirects=False,
        )
        location = response.headers.get('location') or response.headers.get('Location') or ''
        if response.status_code in (301, 302, 303, 307, 308) and location:
            referer, current = current, _resolve(current, location)
            continue
        if response.status_code == 403:
            raise _auth_error_for(response)
        if response.status_code == 429:
            raise _auth_error_for(response)
        if response.status_code != 200:
            raise _auth_error_for(response)
        path = urllib.parse.urlparse(current).path.rstrip('/') or '/'
        content_type = (response.headers.get('content-type') or '').lower()
        text = response.text or ''
        if 'application/json' in content_type or text.lstrip().startswith('{'):
            try:
                payload = response.json()
            except Exception:
                payload = {}
            cont = _extract_step(payload)['continue_url']
            if cont:
                referer, current = current, _resolve(current, cont)
                continue
        if path == '/sign-in-with-chatgpt/consent' or 'pending_agent_registration_decision' in text:
            next_url = _consent_grant(session, current, text)
            # Consent grant is an API call. Follow only redirects/location
            # documentation from here; encountering another auth HTML page is
            # reported instead of guessed.
            return _follow_redirects_only(session, next_url, state)
        if path == '/workspace' or path.startswith(('/workspace/', '/consent/', '/sign-in-with-chatgpt/')):
            next_url = _workspace_select(session, current, text)
            return _follow_redirects_only(session, next_url, state)
        if path == '/choose-an-account':
            next_url = _choose_account(session, current, text)
            referer, current = current, next_url
            continue
        if path == '/email-verification' or 'email_verification' in text.lower() and 'verification code' in text.lower():
            raise AuthError('需要人工处理：OpenAI 要求邮箱验证码，请使用手动授权')
        raise AuthError('OpenAI 停留在需要人工处理的认证页面：' + path)
    raise AuthError('OpenAI 登录重定向次数过多')


def _validate_callback(url, expected_state):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    if query.get("error"):
        raise AuthError("OpenAI 拒绝了授权请求")
    code = (query.get("code") or [""])[0]
    state = (query.get("state") or [""])[0]
    if not code or not state:
        raise AuthError("OAuth 回调缺少授权码或状态")
    if expected_state and state != expected_state:
        raise AuthError("OAuth 回调状态不匹配")
    return url


def run(req):
    auth_url = str(req.get("auth_url") or "").strip()
    email = str(req.get("email") or "").strip().lower()
    password = str(req.get("password") or "")
    twofa = str(req.get("twofa") or "").strip().upper()
    proxy = str(req.get("proxy") or os.environ.get("BETTER_CPA_AUTH_PROXY") or "").strip()
    parsed = urllib.parse.urlparse(auth_url)
    state = (urllib.parse.parse_qs(parsed.query).get("state") or [""])[0]
    if parsed.scheme != "https" or parsed.hostname != "auth.openai.com" or not state:
        raise AuthError("授权地址无效")
    if not email or not password or not twofa:
        raise AuthError("账号关联凭据不完整")

    session = None
    try:
        session = BrowserSession(proxy=proxy, detect_exit_geo=True)
        early = _bootstrap(session, auth_url)
        if early:
            return {"ok": True, "callback_url": _validate_callback(early, state)}

        data = _submit_email(session, email)
        step = _extract_step(data)
        for _ in range(8):
            if _is_password_step(step):
                data = _password_verify(session, password)
                step = _extract_step(data)
                continue
            if _is_mfa_step(step):
                data = _complete_mfa(session, step, twofa)
                step = _extract_step(data)
                continue
            if _is_email_otp_step(step):
                raise AuthError("需要人工处理：OpenAI 要求邮箱验证码，请使用手动授权")
            if _is_phone_step(step):
                raise AuthError("需要人工处理：OpenAI 要求手机号验证，请使用手动授权")
            break
        else:
            raise AuthError("OpenAI 登录步骤过多，请稍后重试")

        cont = step["continue_url"]
        if cont:
            callback = _advance_to_callback(session, cont, state)
            return {"ok": True, "callback_url": callback}
        raise AuthError("自动登录未获得 OAuth 回调地址")
    finally:
        try:
            if session is not None:
                close_browser_session(session)
        except Exception:
            pass


def main():
    try:
        raw = sys.stdin.read(1 << 20)
        req = json.loads(raw or "{}")
        result = run(req)
        sys.stdout.write(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        sys.stdout.flush()
        return 0
    except AuthError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, separators=(",", ":")))
        sys.stdout.flush()
        return 1
    except Exception:
        # Keep credentials out of stderr/stdout. Full traceback is useful only
        # while debugging the helper directly.
        if os.environ.get("BETTER_CPA_LOGIN_DEBUG") == "1":
            traceback.print_exc(file=sys.stderr)
        sys.stdout.write(json.dumps({"ok": False, "error": "自动登录内部错误，请稍后重试"}, ensure_ascii=False, separators=(",", ":")))
        sys.stdout.flush()
        return 1


if __name__ == "__main__":
    sys.exit(main())
