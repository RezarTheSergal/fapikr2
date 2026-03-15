import datetime
import re
import time
from typing import Optional
from uuid import UUID, uuid4

from fastapi import Cookie, Depends, FastAPI, Form, Header, HTTPException, Response, status
from itsdangerous import BadSignature, TimestampSigner
from pydantic import BaseModel, EmailStr, Field, ValidationError, field_validator

app = FastAPI(title="FAPI_KR2", version="1.0")

# 3.1
class UserCreate(BaseModel):
    name: str = Field(..., min_length=1)
    email: EmailStr
    age: Optional[int] = Field(None, gt=0)
    is_subscribed: Optional[bool] = False

    @field_validator("name")
    def non_empty_name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("name must not be empty")
        return v.strip()


@app.post("/create_user", response_model=UserCreate)
def create_user(user: UserCreate):
    return user


# 3.2
sample_products = [
    {"product_id": 123, "name": "Smartphone", "category": "Electronics", "price": 599.99},
    {"product_id": 456, "name": "Phone Case", "category": "Accessories", "price": 19.99},
    {"product_id": 789, "name": "Iphone", "category": "Electronics", "price": 1299.99},
    {"product_id": 101, "name": "Headphones", "category": "Accessories", "price": 99.99},
    {"product_id": 202, "name": "Smartwatch", "category": "Electronics", "price": 299.99},
]


@app.get("/product/{product_id}")
def get_product(product_id: int):
    for product in sample_products:
        if product["product_id"] == product_id:
            return product
    raise HTTPException(status_code=404, detail="Product not found")


@app.get("/products/search")
def search_products(keyword: str, category: Optional[str] = None, limit: int = 10):
    keyword_lower = keyword.lower().strip()
    if not keyword_lower:
        raise HTTPException(status_code=400, detail="keyword is required")

    filtered = []
    for product in sample_products:
        if keyword_lower in product["name"].lower() or keyword_lower in product["category"].lower():
            if category is None or product["category"].lower() == category.lower().strip():
                filtered.append(product)
                if len(filtered) >= limit:
                    break
    return filtered


# 5.1 + 5.2 + 5.3
class LoginData(BaseModel):
    username: str
    password: str


users_db = {
    "user123": {"password": "password123", "full_name": "User 123", "email": "user123@example.com"},
}

# 5.2/5.3 хранилище типа user_id : username
user_sessions = {}

SECRET_KEY = "change-me-to-something-secret"
signer = TimestampSigner(SECRET_KEY, sep=".")


def create_session_token(user_id: str, last_activity_ts: int) -> str:
    raw = f"{user_id}.{last_activity_ts}"
    token = signer.sign(raw).decode()
    return token


def verify_session_token(session_token: str) -> tuple[str, int]:
    try:
        data = signer.unsign(session_token)
    except BadSignature:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")
    
    data_str: str = ""
    if isinstance(data, bytes):
        data_str: str = data.decode()

    try:
        user_id, timestamp_str = data_str.split(".")
        last_ts = int(timestamp_str)
        UUID(user_id)  # Валидация, что user_id - это UUID
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")

    return user_id, last_ts


@app.post("/login")
def login(
    response: Response,
    username: Optional[str] = Form(None),
    password: Optional[str] = Form(None),
    login_data: Optional[LoginData] = None,
):
    if login_data is not None:
        username = username or login_data.username
        password = password or login_data.password

    if not username or not password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="username and password are required")

    user = users_db.get(username)
    if user is None or user.get("password") != password:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user_id = str(uuid4())
    user_sessions[user_id] = username

    now_ts = int(time.time())
    token = create_session_token(user_id, now_ts)

    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        secure=False,
        max_age=300,
    )

    return {"message": "Logged in", "session_token": token}


def get_current_user(
    response: Response,
    session_token: Optional[str] = Cookie(None),
):
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    user_id, last_ts = verify_session_token(session_token)
    now_ts = int(time.time())

    if now_ts - last_ts > 300:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")

    if now_ts - last_ts >= 180:
        # продлить сессию на 5 минут
        new_token = create_session_token(user_id, now_ts)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            secure=False,
            max_age=300,
        )

    username = user_sessions.get(user_id)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    user_data = users_db.get(username, {})
    return {"username": username, "full_name": user_data.get("full_name"), "email": user_data.get("email")}


@app.get("/profile")
def profile(response: Response, current=Depends(get_current_user)):
    return {"message": "Profile data", "user": current}


@app.get("/user")
def get_user(session_token: Optional[str] = Cookie(None)):
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    try:
        user_id, _ = verify_session_token(session_token)
    except HTTPException as exc:
        raise exc

    username = user_sessions.get(user_id)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    user = users_db.get(username)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    return {"username": username, "full_name": user.get("full_name"), "email": user.get("email")}


class CommonHeaders(BaseModel):
    user_agent: str
    accept_language: str

    @field_validator("accept_language")
    def validate_accept_language(cls, value: str) -> str:
        pattern = r"^[A-Za-z]{2,8}(?:-[A-Za-z]{2,8})?(?:,(?:\s)?[A-Za-z]{2,8}(?:-[A-Za-z]{2,8})?(?:;q=[0-9](?:\.[0-9]+)?)?)*$"
        if not re.match(pattern, value):
            raise ValueError("Invalid Accept-Language format")
        return value


def get_common_headers(
    user_agent: str = Header(..., alias="User-Agent"),
    accept_language: str = Header(..., alias="Accept-Language"),
) -> CommonHeaders:
    return CommonHeaders(user_agent=user_agent, accept_language=accept_language)


@app.get("/headers")
def headers(common: CommonHeaders = Depends(get_common_headers)):
    return {"User-Agent": common.user_agent, "Accept-Language": common.accept_language}


@app.get("/info")
def info(common: CommonHeaders = Depends(get_common_headers), response: Response = Response()):
    server_time = datetime.datetime.now().isoformat()
    response.headers["X-Server-Time"] = server_time
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {"User-Agent": common.user_agent, "Accept-Language": common.accept_language},
    }