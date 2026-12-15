import hashlib
import hmac
import os
import re
from uuid import UUID

import requests
from flask import Flask, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32768
ORIGINS = {"http://localhost:1420", "http://tauri.localhost", "https://tauri.localhost"}
NICK = re.compile(r"[A-Za-z0-9_]{3,16}")
LOGIN_ERROR = "Проверьте данные для входа или войдите заново"


class Failure(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


@app.errorhandler(Failure)
def failure(error):
    return {"error": error.message}, error.status


@app.after_request
def headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.vary.add("Origin")
    origin = request.headers.get("Origin")
    if origin in ORIGINS:
        response.headers.update({
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
        })
    return response


def string(data, key):
    value = data.get(key)
    return value if isinstance(value, str) else ""


def supabase(path, body=None, *, params=None, admin=False, token=None):
    key = os.environ["SUPABASE_SERVICE_ROLE_KEY" if admin else "SUPABASE_ANON_KEY"]
    headers = {"apikey": key, "Accept": "application/json"}
    if token or not key.startswith("sb_"):
        headers["Authorization"] = "Bearer " + (token or key)
    url = os.environ["SUPABASE_URL"].rstrip("/") + path
    response = requests.request("POST" if body is not None else "GET", url,
                                headers=headers, params=params, json=body,
                                timeout=(3, 6), allow_redirects=False)
    if response.status_code == 429:
        raise Failure(429, "Слишком много запросов")
    if response.status_code >= 500 or response.is_redirect:
        raise Failure(502, "Ошибка сервера")
    result = response.json()
    if not response.ok:
        if path.startswith("/auth/v1/admin/users") and response.status_code == 422:
            raise Failure(409, "Не удалось создать аккаунт")
        if path.startswith("/auth/"):
            raise Failure(401, LOGIN_ERROR)
        if result.get("code") == "23505":
            raise Failure(409, "UID занят" if path.endswith("nfr_admin") else "Никнейм занят")
        message = result.get("message", "")
        if "MISMATCH" in message:
            raise Failure(403, "Аккаунт привязан к другому устройству")
        if "BANNED" in message:
            raise Failure(403, "Аккаунт заблокирован")
        if path.endswith("nfr_admin"):
            raise Failure(403, "Действие недоступно")
        raise Failure(502, "Не удалось получить профиль")
    return result


def verified(data, device):
    token = string(data, "access_token")
    if not token or any(c.isspace() for c in token):
        raise Failure(401, LOGIN_ERROR)
    user = supabase("/auth/v1/user", token=token)
    rows = supabase("/rest/v1/profiles", admin=True, params={
        "select": "id,uid,nickname,role,hwid_tail",
        "id": "eq." + user["id"], "hwid_hash": "eq." + device, "banned": "eq.false",
    })
    if len(rows) != 1 or not NICK.fullmatch(rows[0]["nickname"]):
        raise Failure(403, "Доступ запрещён")
    profile = rows[0]
    if data["action"] == "verify":
        return {"profile": profile}
    if profile["role"] not in ("Admin", "Owner"):
        raise Failure(403, "Доступ запрещён")
    op = string(data, "op")
    page = data.get("page", 0)
    if op not in ("list", "ban", "unban", "uid", "reset", "role") or type(page) is not int or not 0 <= page <= 100000:
        raise Failure(400, "Неверный запрос")
    try:
        target = None if op == "list" else str(UUID(string(data, "target")))
    except ValueError:
        raise Failure(400, "Неверный запрос")
    return supabase("/rest/v1/rpc/nfr_admin", {
        "actor": user["id"], "device": device, "op": op, "target": target,
        "val": str(data.get("value", "")), "pg": page,
    }, admin=True)


def sign_in(data):
    nickname = string(data, "nickname")
    password = string(data, "password")
    if not NICK.fullmatch(nickname):
        raise Failure(400, "Проверьте никнейм")
    if not 8 <= len(password) <= 128:
        raise Failure(400, "Пароль должен содержать от 8 до 128 символов")
    registering = data["action"] == "register"
    if registering and data.get("confirmation") != password:
        raise Failure(400, "Пароли не совпадают")
    rows = supabase("/rest/v1/profiles", admin=True, params={
        "select": "id", "nickname": "ilike." + nickname.replace("_", r"\_"),
    })
    email = "nfr-" + nickname.lower() + "@accounts.invalid"
    if registering:
        if rows:
            raise Failure(409, "Никнейм занят")
        supabase("/auth/v1/admin/users", {
            "email": email, "password": password, "email_confirm": True,
            "user_metadata": {"nickname": nickname},
        }, admin=True)
    elif rows:
        account = supabase("/auth/v1/admin/users/" + rows[0]["id"], admin=True)
        email = account["email"]
    session = supabase("/auth/v1/token", {"email": email, "password": password},
                       params={"grant_type": "password"})
    if rows and session["user"]["id"] != rows[0]["id"]:
        raise Failure(401, LOGIN_ERROR)
    return session


@app.route("/api/auth", methods=["GET", "OPTIONS", "POST"])
def auth():
    if request.method == "OPTIONS":
        return "", 204
    if request.method != "POST":
        return {"error": "Используйте POST"}, 405
    if not all(os.getenv(k) for k in ("SUPABASE_URL", "SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY", "HWID_SECRET")):
        raise Failure(503, "Сервер ещё не настроен")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise Failure(400, "Неверный запрос")
    hwid = string(data, "hwid")
    if not re.fullmatch("[a-f0-9]{64}", hwid):
        raise Failure(400, "Ошибка HWID")
    device = hmac.new(os.environ["HWID_SECRET"].encode(), hwid.encode(), hashlib.sha256).hexdigest()
    action = string(data, "action")
    try:
        if action in ("verify", "admin"):
            return verified(data, device)
        if action == "refresh" and string(data, "refresh_token"):
            session = supabase("/auth/v1/token", {"refresh_token": data["refresh_token"]},
                               params={"grant_type": "refresh_token"})
        elif action in ("register", "login"):
            session = sign_in(data)
        else:
            raise Failure(400, "Неверный запрос")
        user = session["user"]
        profile = supabase("/rest/v1/rpc/nfr_login", {
            "uid": user["id"], "nick": (user.get("user_metadata") or {}).get("nickname", ""),
            "device": device, "tail": f"{int(hwid, 16) % 10000:04d}",
        }, admin=True)
        return {"profile": profile, "access_token": session["access_token"],
                "refresh_token": session["refresh_token"]}
    except (requests.RequestException, ValueError, KeyError, TypeError):
        raise Failure(502, "Ошибка сервера")
