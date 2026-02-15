"""
Сервер MyMessenger — регистрация по телефону, чаты, WebSocket.
Запуск: uvicorn main:app --host 0.0.0.0 --port 8080
"""
import json
import random
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Depends, Header, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# JWT
import jwt
from passlib.context import CryptContext

SECRET_KEY = "my-messenger-secret-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 365

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
pending_codes = {}  # phone -> {code, expires_at}
CODE_TTL_SEC = 300

DB_PATH = Path(__file__).parent / "mymessenger.db"
active_websockets = {}  # username -> set of WebSocket


# --- Pydantic models (как в Android CloudApi) ---
class RegisterRequest(BaseModel):
    username: str
    password: str
    display_name: str = ""

class LoginRequest(BaseModel):
    username: str
    password: str

class RequestCodeRequest(BaseModel):
    phone: str

class RequestCodeResponse(BaseModel):
    ok: bool = True
    code: str | None = None

class VerifyCodeRequest(BaseModel):
    phone: str
    code: str
    first_name: str = ""

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: int
    username: str

class UserResponse(BaseModel):
    id: int
    username: str
    display_name: str | None = None
    phone: str | None = None

class SendMessageRequest(BaseModel):
    recipient_username: str
    content: str

class SendMessageResponse(BaseModel):
    id: int
    message: str

class ChatMessageResponse(BaseModel):
    id: int
    content: str
    created_at: str
    is_mine: bool
    is_read: bool | None = None


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(conn: sqlite3.Connection):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT,
            display_name TEXT,
            phone TEXT UNIQUE
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_username TEXT NOT NULL,
            recipient_username TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(sender_username, recipient_username);
    """)
    conn.commit()


def normalize_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    if len(digits) == 11 and digits.startswith("8"):
        digits = "7" + digits[1:]
    if len(digits) == 11 and digits.startswith("7"):
        return "+" + digits
    if digits and not phone.strip().startswith("+"):
        return "+" + digits
    return "+" + digits if digits else phone


def create_access_token(username: str, user_id: int) -> str:
    expire = datetime.now(timezone.utc).timestamp() + ACCESS_TOKEN_EXPIRE_DAYS * 86400
    return jwt.encode(
        {"sub": username, "user_id": user_id, "exp": expire},
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


def decode_token(token: str) -> dict | None:
    try:
        if token.startswith("Bearer "):
            token = token[7:]
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


def get_current_username(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Not authorized")
    payload = decode_token(authorization)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload["sub"]


# --- FastAPI app ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    conn = sqlite3.connect(DB_PATH)
    init_db(conn)
    conn.close()
    yield
    # cleanup
    pending_codes.clear()
    active_websockets.clear()


app = FastAPI(title="MyMessenger Server", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    """Health check — используется Render и для пробуждения сервера."""
    return {"status": "ok", "service": "mymessenger"}


# --- Auth ---
@app.post("/api/auth/register", response_model=TokenResponse)
def register(body: RegisterRequest, db: sqlite3.Connection = Depends(get_db)):
    init_db(db)
    username = (body.username or "").strip()
    if not username:
        raise HTTPException(status_code=400, detail="Username required")
    cur = db.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    )
    if cur.fetchone():
        raise HTTPException(status_code=400, detail="Username taken")
    password_hash = pwd_context.hash(body.password)
    db.execute(
        "INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)",
        (username, password_hash, (body.display_name or username).strip() or username),
    )
    db.commit()
    user_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    token = create_access_token(username, user_id)
    return TokenResponse(access_token=token, user_id=user_id, username=username)


@app.post("/api/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, db: sqlite3.Connection = Depends(get_db)):
    cur = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (body.username.strip(),),
    )
    row = cur.fetchone()
    if not row or not pwd_context.verify(body.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid login")
    token = create_access_token(row["username"], row["id"])
    return TokenResponse(access_token=token, user_id=row["id"], username=row["username"])


@app.post("/api/auth/request_code", response_model=RequestCodeResponse)
def request_code(body: RequestCodeRequest):
    phone = normalize_phone((body.phone or "").strip())
    if len(phone) < 10:
        raise HTTPException(status_code=400, detail="Invalid phone")
    code = "".join(random.choices("0123456789", k=5))
    pending_codes[phone] = {"code": code, "expires": time.time() + CODE_TTL_SEC}
    # В продакшене: отправить SMS (Twilio, etc.)
    return RequestCodeResponse(ok=True, code=code)  # для теста возвращаем код


@app.post("/api/auth/verify", response_model=TokenResponse)
def verify(body: VerifyCodeRequest, db: sqlite3.Connection = Depends(get_db)):
    init_db(db)
    phone = normalize_phone((body.phone or "").strip())
    code = (body.code or "").strip()
    first_name = (body.first_name or "").strip() or "Пользователь"

    p = pending_codes.get(phone)
    if not p or p["code"] != code or p["expires"] < time.time():
        raise HTTPException(status_code=401, detail="Неверный или просроченный код")
    del pending_codes[phone]

    cur = db.execute("SELECT id, username FROM users WHERE phone = ?", (phone,))
    row = cur.fetchone()
    if row:
        user_id, username = row["id"], row["username"]
        db.execute(
            "UPDATE users SET display_name = ? WHERE id = ?",
            (first_name, user_id),
        )
        db.commit()
    else:
        username = phone
        db.execute(
            "INSERT INTO users (username, display_name, phone) VALUES (?, ?, ?)",
            (username, first_name, phone),
        )
        db.commit()
        user_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]

    token = create_access_token(username, user_id)
    return TokenResponse(access_token=token, user_id=user_id, username=username)


@app.get("/api/auth/me", response_model=UserResponse)
def get_me(authorization: str | None = Header(None), db: sqlite3.Connection = Depends(get_db)):
    username = get_current_username(authorization)
    cur = db.execute(
        "SELECT id, username, display_name, phone FROM users WHERE username = ?",
        (username,),
    )
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse(
        id=row["id"],
        username=row["username"],
        display_name=row["display_name"],
        phone=row["phone"],
    )


# --- Messages ---
@app.get("/api/messages/users", response_model=list[UserResponse])
def get_users(authorization: str | None = Header(None), db: sqlite3.Connection = Depends(get_db)):
    get_current_username(authorization)
    cur = db.execute(
        "SELECT id, username, display_name, phone FROM users ORDER BY username"
    )
    return [
        UserResponse(
            id=r["id"],
            username=r["username"],
            display_name=r["display_name"],
            phone=r["phone"],
        )
        for r in cur.fetchall()
    ]


def _chat_messages(db: sqlite3.Connection, me: str, other: str, limit: int):
    cur = db.execute(
        """
        SELECT id, sender_username, content, created_at
        FROM messages
        WHERE (sender_username = ? AND recipient_username = ?)
           OR (sender_username = ? AND recipient_username = ?)
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (me, other, other, me, limit),
    )
    rows = cur.fetchall()
    rows.reverse()
    return [
        ChatMessageResponse(
            id=r["id"],
            content=r["content"],
            created_at=r["created_at"],
            is_mine=(r["sender_username"] == me),
            is_read=None,
        )
        for r in rows
    ]


@app.get("/api/messages/chat/{username}", response_model=list[ChatMessageResponse])
def get_chat(
    username: str,
    authorization: str | None = Header(None),
    limit: int = Query(100, le=500),
    db: sqlite3.Connection = Depends(get_db),
):
    me = get_current_username(authorization)
    return _chat_messages(db, me, username.strip(), limit)


@app.post("/api/messages/send", response_model=SendMessageResponse)
async def send_message(
    body: SendMessageRequest,
    authorization: str | None = Header(None),
    db: sqlite3.Connection = Depends(get_db),
):
    me = get_current_username(authorization)
    recipient = (body.recipient_username or "").strip()
    if not recipient:
        raise HTTPException(status_code=400, detail="recipient_username required")
    cur = db.execute("SELECT id FROM users WHERE username = ?", (recipient,))
    if not cur.fetchone():
        raise HTTPException(status_code=404, detail="User not found")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    db.execute(
        "INSERT INTO messages (sender_username, recipient_username, content, created_at) VALUES (?, ?, ?, ?)",
        (me, recipient, (body.content or "").strip(), now),
    )
    db.commit()
    msg_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]

    payload = json.dumps({
        "type": "new_message",
        "sender": me,
        "content": (body.content or "").strip(),
    })
    if recipient in active_websockets:
        for ws in list(active_websockets[recipient]):
            try:
                await ws.send_text(payload)
            except Exception:
                pass

    return SendMessageResponse(id=msg_id, message=(body.content or "").strip())


# --- WebSocket (мгновенные уведомления о новых сообщениях) ---
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    token = websocket.query_params.get("token") or ""
    payload = decode_token(token)
    if not payload:
        await websocket.close(code=4001)
        return
    username = payload.get("sub")
    if not username:
        await websocket.close(code=4001)
        return
    if username not in active_websockets:
        active_websockets[username] = set()
    active_websockets[username].add(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Клиент может слать ping; можно игнорировать или отвечать pong
    except WebSocketDisconnect:
        pass
    finally:
        active_websockets[username].discard(websocket)
        if not active_websockets[username]:
            del active_websockets[username]
