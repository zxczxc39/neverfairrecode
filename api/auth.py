"""NeverFair Recode. Vercel Python Function, standard library only."""
from http.cookies import SimpleCookie
import time
import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler
from urllib.request import Request, urlopen
from urllib.error import HTTPError

ORIGINS = {"http://localhost:1420", "http://tauri.localhost", "https://tauri.localhost"}


class Failure(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message


def request(path, data=None, *, public=False, token=None, method=None):
    key = os.environ["SUPABASE_ANON_KEY" if public else "SUPABASE_SERVICE_ROLE_KEY"]
    headers = {"apikey": key, "Content-Type": "application/json"}
    if token or not key.startswith("sb_"):
        headers["Authorization"] = "Bearer " + (token or key)
    url = os.environ["SUPABASE_URL"].rstrip("/") + path
    if path == "/rest/v1/profiles":
        headers["Prefer"] = "return=representation"
    req = Request(url, None if data is None else json.dumps(data).encode(), headers, method=method)
    try:
        with urlopen(req, timeout=8) as response:
            return None if response.status==204 else json.load(response)
    except HTTPError as exc:
        body = exc.read(8192).decode(errors="replace")
        if exc.code == 429:
            raise Failure(429, "Слишком много запросов")
        for code, text in [("MISMATCH", "Аккаунт привязан к другому устройству"),
                           ("BANNED", "Аккаунт заблокирован"), ("DENIED", "Доступ запрещён")]:
            if code in body:
                raise Failure(403, text)
        if path.endswith(("nfr_social","nfr_groups")):
            for code,msg in [("GROUP_LIMIT","Достигнут лимит групп"),("HANDLE_USED","Username занят"),("23505","Username занят"),("NOT_FOUND","Пользователь не найден"),("WAIT_REPLY","Дождитесь ответа"),("RATE_LIMIT","Слишком много сообщений"),("INVALID_NAME","Проверьте username"),("PGRST202","Примените schema.sql")]:
                if code in body: raise Failure(409,msg)
        if "23505" in body:
            raise Failure(409, "UID занят" if path.endswith("admin") else "Никнейм занят")
        if path.startswith("/auth/v1/token") or path == "/auth/v1/user":
            raise Failure(401, "Проверьте данные для входа или войдите заново")
        if path == "/auth/v1/admin/users":
            raise Failure(409, "Не удалось создать аккаунт")
        raise Failure(502, "Ошибка сервера")


def chat_signature(uid,expiry,device):
    return hmac.new(os.environ["HWID_SECRET"].encode(),f"chat:{uid}:{expiry}:{device}".encode(),hashlib.sha256).hexdigest()


def playtime(user):
    stats = (user.get("app_metadata") or {}).get("nfr_stats") or {}
    return {k: stats.get(k, 0) for k in ("seconds", "last_session")}


def dispatch(b, saved=None):
    if not all(os.getenv(k) for k in ("SUPABASE_URL", "SUPABASE_ANON_KEY",
                                       "SUPABASE_SERVICE_ROLE_KEY", "HWID_SECRET")):
        raise Failure(503, "Сервер ещё не настроен")
    action=b.get("action")
    web=action in ("web_login","web_chat","web_register","web_resume","web_logout")
    hwid = "0"*64 if web else b.get("hwid")
    if not isinstance(hwid, str) or not re.fullmatch("[a-f0-9]{64}", hwid):
        raise Failure(400, "Ошибка HWID")
    device = hmac.new(os.environ["HWID_SECRET"].encode(), hwid.encode(), hashlib.sha256).hexdigest()
    action = b.get("action")
    if action in ("verify", "stats", "admin", "social","web_chat"):
        token = b.get("access_token")
        if not isinstance(token, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", token):
            raise Failure(401, "Войдите в аккаунт заново")
        if web:
            parts=token.split(".")
            if len(parts)!=3 or not re.fullmatch("[a-f0-9-]{36}",parts[0]) or not parts[1].isdigit() or int(parts[1])<time.time():
                raise Failure(401,"Войдите заново")
            user={"id":parts[0]}
        else:
            user = request("/auth/v1/user", public=True, token=token)
        rows = request("/rest/v1/profiles?select=id,uid,nickname,role,hwid_tail,edition,hwid_hash,banned&id=eq." + user["id"])
        if web and rows:
            device=rows[0]["hwid_hash"]
            if not device or not hmac.compare_digest(parts[2],chat_signature(user["id"],parts[1],device)):
                raise Failure(401,"Войдите заново")
        if not rows or rows[0].pop("banned") or rows[0].pop("hwid_hash") != device:
            raise Failure(403, "Доступ запрещён")
        if action == "stats":
            total, last = b.get("seconds"), b.get("last_session")
            now = int(time.time())
            if not (type(total) is int and type(last) is int and 0 <= total < now and 0 < last <= now+300):
                raise Failure(400, "Проверьте время системы")
            previous = playtime(user)
            merged = dict(seconds=max(total,previous["seconds"]),last_session=max(last,previous["last_session"]))
            if previous != merged:
                request("/auth/v1/admin/users/"+user["id"], {"app_metadata":{"nfr_stats":merged}}, method="PUT")
            return merged
        if action in ("social","web_chat"):
            from uuid import UUID
            op = b.get("op")
            value = b.get("value", "")
            groups=("rooms","create","lookup","join","info","invite","acceptRoom","leave","rotate","closeRoom","posts","post")
            if not isinstance(value, str) or len(value)>({"avatar":18000,"banner":190000}.get(op,2000) if isinstance(op,str) else 0) or op not in groups+("avatar","banner","card","uid","userlink","username","home","find","request","accept","remove","send","read","block","unblock"):
                raise Failure(400, "Неверный запрос")
            target = str(UUID(b["target"])) if b.get("target") else None
            return request("/rest/v1/rpc/"+("nfr_groups" if op in groups else "nfr_social"),dict(me=user["id"],device=device,
                op=op,other_id=target,content=value,older=int(b["older"]) if b.get("older") else None))
        if action == "verify":
            return {"profile": {**rows[0], **playtime(user)}}
        if rows[0]["role"] == "Tester":
            if b.get("op") != "list":
                raise Failure(403, "Доступ запрещён")
            page = max(0, min(100000, int(b.get("page", 0))))
            result = request("/rest/v1/rpc/nfr_admin", dict(
                actor=user["id"], device=device, op="list", target=None, val="", pg=page))
            fields = ("nickname", "uid", "role", "edition", "created_at")
            return {"profiles": [{k: row.get(k) for k in fields} for row in result["profiles"]]}
        if rows[0]["role"] not in ("Admin", "Owner"):
            raise Failure(403, "Доступ запрещён")
        op = b.get("op")
        if op not in ("list", "role", "uid", "reset", "edition", "ban", "unban"):
            raise Failure(400, "Неверный запрос")
        if op == "role" and (rows[0]["role"] != "Owner" or b.get("value") not in ("Member","Tester","Admin","Owner")):
            raise Failure(403, "Доступ запрещён")
        if op == "edition" and b.get("value") not in ("Recode", "Beta"):
            raise Failure(400, "Неверное издание")
        if op == "list":
            page=max(0,min(100000,int(b.get("page",0))))
            result={}
            for name,path in [("profiles", f"profiles?select=id,nickname,uid,role,edition,hwid_tail,created_at,banned&order=created_at.asc,id.asc&limit=51&offset={page*50}"),
                              ("logs","nfr_logs?select=ts,who,event,subject&order=seq.desc&limit=250")]:
                try:
                    result[name]=request("/rest/v1/"+path)
                except Failure:
                    result[name]=[]
                    result[name+"_error"]="Проверьте schema.sql и права service_role"
            return result
        return request("/rest/v1/rpc/nfr_admin", dict(actor=user["id"], device=device,
                       op=op, target=b.get("target") or None, val=str(b.get("value", "")),
                       pg=int(b.get("page", 0))))
    if action in ("web_resume","web_logout"):
        if not saved:
            if action=="web_logout":
                return {}
            raise Failure(401,"Вход не сохранён")
        session=request("/auth/v1/token?grant_type=refresh_token",dict(refresh_token=saved),public=True)
        if action=="web_logout":
            request("/auth/v1/logout?scope=local",{},public=True,token=session["access_token"])
            return {}
    elif action == "refresh" and b.get("refresh_token"):
        session = request("/auth/v1/token?grant_type=refresh_token",
                          {"refresh_token": b["refresh_token"]}, public=True)
    elif action in ("login", "register","web_login","web_register"):
        nick, pwd = b.get("nickname"), b.get("password")
        if not isinstance(nick, str) or not re.fullmatch("[A-Za-z0-9_]{3,16}", nick):
            raise Failure(400, "Проверьте никнейм")
        if not isinstance(pwd, str) or not 8 <= len(pwd) <= 128:
            raise Failure(400, "Пароль должен содержать от 8 до 128 символов")
        if action in ("register","web_register") and pwd != b.get("confirmation"):
            raise Failure(400, "Пароли не совпадают")
        found = request("/rest/v1/profiles?select=id&nickname=ilike." + nick.replace("_", "%5C_"))
        email = "nfr-" + nick.lower() + "@accounts.invalid"
        if action in ("register","web_register"):
            if found:
                raise Failure(409, "Никнейм занят")
            request("/auth/v1/admin/users", dict(email=email, password=pwd,
                    email_confirm=True, user_metadata={"nickname": nick}))
        elif found:
            email = request("/auth/v1/admin/users/" + found[0]["id"])["email"]
        session = request("/auth/v1/token?grant_type=password",
                          dict(email=email, password=pwd), public=True)
        if found and found[0]["id"] != session["user"]["id"]:
            raise Failure(401, "Войдите в аккаунт заново")
    else:
        raise Failure(400, "Неверный запрос")
    user = session["user"]
    if web:
        rows=request("/rest/v1/profiles?select=id,nickname,uid,username,role,edition,hwid_hash,hwid_tail,created_at,banned&id=eq."+user["id"])
        if action!="web_resume" and not rows and user.get("user_metadata",{}).get("nickname","").lower()==nick.lower():
            rows=request("/rest/v1/profiles",dict(id=user["id"],nickname=nick))
            rows=[{k:rows[0].get(k) for k in ("id","nickname","uid","username","role","edition","hwid_hash","hwid_tail","created_at","banned")}]
        if not rows or rows[0].pop("banned"):
            raise Failure(403,"Доступ запрещён")
        rows[0].update(playtime(user))
        if not rows[0].get("hwid_hash"):
            rows[0].pop("hwid_hash",None)
            return dict(_cookie=session["refresh_token"],profile=rows[0],access_token=None)
        expiry=str(int(time.time())+3600)
        sig=chat_signature(user["id"],expiry,rows[0].pop("hwid_hash"))
        return dict(_cookie=session["refresh_token"],profile=rows[0],access_token=user["id"]+"."+expiry+"."+sig)
    profile = request("/rest/v1/rpc/nfr_login", dict(uid=user["id"],
                      nick=user.get("user_metadata", {}).get("nickname", ""),
                      device=device, tail=f"{int(hwid,16)%10000:04}"))
    names=request("/rest/v1/profiles?select=username,created_at&id=eq."+user["id"])
    profile.update(playtime(user))
    profile["created_at"]=names[0]["created_at"] if names else user.get("created_at")
    profile["username"]=names[0]["username"] if names else None
    return dict(profile=profile, access_token=session["access_token"],
                refresh_token=session["refresh_token"])


class handler(BaseHTTPRequestHandler):
    def reply(self, status, value=None):
        body = json.dumps(value, ensure_ascii=False).encode() if value is not None else b""
        self.send_response(status)
        origin = self.headers.get("Origin")
        if origin in ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
        if hasattr(self,"session_cookie"):
            self.send_header("Set-Cookie",self.session_cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.reply(204)

    def do_GET(self):
        self.reply(405, {"error": "Используйте POST"})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if not 0 < n <= 210000:
                raise Failure(400, "Неверный запрос")
            data = json.loads(self.rfile.read(n))
            if not isinstance(data, dict):
                raise Failure(400, "Неверный запрос")
            action=data.get("action")
            if action in ("web_login","web_register","web_resume","web_logout"):
                if self.headers.get("Origin")!="https://neverfairrecode.vercel.app" or self.headers.get_content_type()!="application/json":
                    raise Failure(403,"Откройте сайт NeverFair")
                cookie=SimpleCookie(self.headers.get("Cookie","")).get("__Host-nfr")
                saved=cookie.value if cookie else ""
                remember=saved.startswith("p.") if action=="web_resume" else data.get("remember",True) is True
                flags="; Path=/; Secure; HttpOnly; SameSite=Strict"
                if action=="web_logout":
                    self.session_cookie="__Host-nfr=; Max-Age=0"+flags
                try:
                    result=dispatch(data,saved[2:])
                except Failure as err:
                    if action=="web_logout":
                        return self.reply(200,{})
                    if action=="web_resume" and err.status in (401,403):
                        self.session_cookie="__Host-nfr=; Max-Age=0"+flags
                    raise
                if action!="web_logout":
                    token=result.pop("_cookie")
                    self.session_cookie="__Host-nfr="+("p." if remember else "s.")+token+flags+("; Max-Age=7776000" if remember else "")
                return self.reply(200,result)
            self.reply(200, dispatch(data))
        except Failure as e:
            self.reply(e.status, {"error": e.message})
        except (ValueError, TypeError):
            self.reply(400, {"error": "Неверный запрос"})
        except Exception:
            self.reply(502, {"error": "Ошибка сервера"})

