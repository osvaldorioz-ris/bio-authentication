"""
Prototipo de login biométrico (huella / Face ID) con WebAuthn (passkeys).

El navegador del celular delega la verificación al sistema operativo
(huella, Face ID, desbloqueo facial o PIN del dispositivo). El servidor
nunca recibe la huella ni la cara: sólo una firma criptográfica hecha con
una llave privada que vive en el chip seguro del teléfono.

Ejecutar:
    pip install -r requirements.txt
    uvicorn app:app --host 0.0.0.0 --port 8000

Variables de entorno opcionales:
    RP_ID     dominio de la app (ej. "mi-tunel.trycloudflare.com"). Por defecto se
              toma del encabezado Host de cada petición.
    ORIGIN    origen completo (ej. "https://mi-tunel.trycloudflare.com").
    DB_PATH   ruta del archivo SQLite (por defecto "usuarios.db").
"""

import os
import secrets
import sqlite3
import time
from contextlib import closing

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_NAME = "Mi App (prototipo)"
DB_PATH = os.getenv("DB_PATH", "usuarios.db")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CHALLENGE_TTL = 120  # segundos
SESSION_COOKIE = "sesion"

app = FastAPI(title="Login biométrico con WebAuthn")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")

# Estado en memoria (suficiente para un prototipo; en producción usar Redis o la BD).
pending_challenges: dict[str, dict] = {}   # flow_id -> {challenge, username, user_id, expires}
sessions: dict[str, str] = {}              # token -> username


# --------------------------------------------------------------------------- BD
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


with closing(db()) as c:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            username TEXT PRIMARY KEY,
            user_id  BLOB NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS credenciales (
            credential_id TEXT PRIMARY KEY,         -- base64url
            username      TEXT NOT NULL REFERENCES usuarios(username),
            public_key    BLOB NOT NULL,
            sign_count    INTEGER NOT NULL,
            creada        REAL NOT NULL
        );
        """
    )
    c.commit()


# ---------------------------------------------------------------- utilidades
def rp_and_origin(request: Request) -> tuple[str, str]:
    """Determina el RP ID y el origen esperados (soporta túneles HTTPS)."""
    rp_id = os.getenv("RP_ID")
    origin = os.getenv("ORIGIN")
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "localhost")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    if not rp_id:
        rp_id = host.split(":")[0]
    if not origin:
        origin = f"{proto}://{host}"
    return rp_id, origin


def new_flow(**data) -> str:
    now = time.time()
    for k in [k for k, v in pending_challenges.items() if v["expires"] < now]:
        pending_challenges.pop(k, None)
    flow_id = secrets.token_urlsafe(16)
    pending_challenges[flow_id] = {**data, "expires": now + CHALLENGE_TTL}
    return flow_id


def take_flow(flow_id: str) -> dict:
    flow = pending_challenges.pop(flow_id, None)
    if not flow or flow["expires"] < time.time():
        raise HTTPException(400, "El reto expiró o no existe. Intenta de nuevo.")
    return flow


def start_session(request: Request, response: Response, username: str):
    token = secrets.token_urlsafe(32)
    sessions[token] = username
    _, origin = rp_and_origin(request)
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="strict", secure=origin.startswith("https")
    )


class UsernameIn(BaseModel):
    username: str | None = None


class FinishIn(BaseModel):
    flow_id: str
    credential: dict


# ------------------------------------------------------------------- páginas
@app.get("/")
def index():
    return FileResponse(os.path.join(BASE_DIR, "static", "index.html"))


# ------------------------------------------------------------------ registro
@app.post("/api/register/start")
def register_start(body: UsernameIn, request: Request):
    username = (body.username or "").strip().lower()
    if not username:
        raise HTTPException(400, "Escribe un nombre de usuario.")
    rp_id, _ = rp_and_origin(request)

    with closing(db()) as c:
        row = c.execute("SELECT user_id FROM usuarios WHERE username=?", (username,)).fetchone()
        user_id = row["user_id"] if row else secrets.token_bytes(32)
        existing = c.execute(
            "SELECT credential_id FROM credenciales WHERE username=?", (username,)
        ).fetchall()

    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_name=username,
        user_id=user_id,
        user_display_name=username,
        # PLATFORM = usar el sensor del propio celular (huella / Face ID),
        # no una llave USB ni otro dispositivo.
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"])) for r in existing
        ],
    )
    flow_id = new_flow(challenge=options.challenge, username=username, user_id=user_id)
    return {"flow_id": flow_id, "options": options_to_json(options)}


@app.post("/api/register/finish")
def register_finish(body: FinishIn, request: Request, response: Response):
    flow = take_flow(body.flow_id)
    rp_id, origin = rp_and_origin(request)
    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=flow["challenge"],
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,  # exige huella/rostro/PIN
        )
    except Exception as e:
        raise HTTPException(400, f"Registro rechazado: {e}")

    with closing(db()) as c:
        c.execute(
            "INSERT OR IGNORE INTO usuarios(username, user_id) VALUES (?, ?)",
            (flow["username"], flow["user_id"]),
        )
        c.execute(
            "INSERT INTO credenciales VALUES (?, ?, ?, ?, ?)",
            (
                bytes_to_base64url(verified.credential_id),
                flow["username"],
                verified.credential_public_key,
                verified.sign_count,
                time.time(),
            ),
        )
        c.commit()

    start_session(request, response, flow["username"])
    return {"ok": True, "username": flow["username"]}


# --------------------------------------------------------------------- login
@app.post("/api/login/start")
def login_start(body: UsernameIn, request: Request):
    rp_id, _ = rp_and_origin(request)
    username = (body.username or "").strip().lower() or None
    allow = None
    if username:
        with closing(db()) as c:
            rows = c.execute(
                "SELECT credential_id FROM credenciales WHERE username=?", (username,)
            ).fetchall()
        if not rows:
            raise HTTPException(404, "Ese usuario no tiene huella/rostro registrado.")
        allow = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["credential_id"])) for r in rows]
    # Sin usuario: el celular muestra las passkeys guardadas para este sitio
    # ("login sin contraseña y sin escribir usuario").

    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=allow,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    flow_id = new_flow(challenge=options.challenge, username=username)
    return {"flow_id": flow_id, "options": options_to_json(options)}


@app.post("/api/login/finish")
def login_finish(body: FinishIn, request: Request, response: Response):
    flow = take_flow(body.flow_id)
    rp_id, origin = rp_and_origin(request)
    cred_id = body.credential.get("id", "")

    with closing(db()) as c:
        row = c.execute("SELECT * FROM credenciales WHERE credential_id=?", (cred_id,)).fetchone()
    if not row:
        raise HTTPException(400, "Credencial desconocida para este sitio.")
    if flow["username"] and row["username"] != flow["username"]:
        raise HTTPException(400, "La credencial no pertenece a ese usuario.")

    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=flow["challenge"],
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=row["public_key"],
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
    except Exception as e:
        raise HTTPException(400, f"Login rechazado: {e}")

    with closing(db()) as c:
        c.execute(
            "UPDATE credenciales SET sign_count=? WHERE credential_id=?",
            (verified.new_sign_count, cred_id),
        )
        c.commit()

    start_session(request, response, row["username"])
    return {"ok": True, "username": row["username"]}


# ------------------------------------------------------------------- sesión
@app.get("/api/me")
def me(request: Request):
    user = sessions.get(request.cookies.get(SESSION_COOKIE, ""))
    if not user:
        raise HTTPException(401, "No has iniciado sesión.")
    return {"username": user}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}
