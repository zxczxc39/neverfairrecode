"""Optional Flask adapter. The Vercel package uses api/auth.py directly."""
from flask import Flask, request
from api.auth import dispatch, Failure, ORIGINS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32768

@app.after_request
def cors(response):
    origin=request.headers.get("Origin")
    if origin in ORIGINS:
        response.headers.update({"Access-Control-Allow-Origin":origin, "Access-Control-Allow-Methods":"POST, OPTIONS", "Access-Control-Allow-Headers":"Content-Type", "Vary":"Origin"})
    response.headers["Cache-Control"]="no-store"
    return response

@app.post("/api/auth")
def endpoint():
    data=request.get_json(silent=True)
    if not isinstance(data,dict):
        return {"error":"Неверный запрос"},400
    try:
        return dispatch(data)
    except Failure as err:
        return {"error":err.message},err.status
    except (ValueError,TypeError):
        return {"error":"Неверный запрос"},400
