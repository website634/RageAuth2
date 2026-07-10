import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated
import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel
from authgate.config import ADMIN_PASSWORD, ADMIN_USERNAME
from authgate.entrypoints.fastapi.dependencies import PasswordHasher
from authgate.entrypoints.fastapi.jwt_security import (
    ADMIN_JWT_AUDIENCE,
    ADMIN_JWT_SIGNING_KEY,
    JWT_ISSUER,
    JWT_REQUIRED_CLAIMS,
)
from authgate.service_layer.interfaces import PasswordHasher as PasswordHasherInterface

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 5
REFRESH_TOKEN_EXPIRE_DAYS = 30


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str


class TokenData(BaseModel):
    username: str | None = None
    token_type: str | None = None


class AuthUser(BaseModel):
    username: str


class RefreshRequest(BaseModel):
    refresh_token: str


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)

router = APIRouter()


def authenticate_user(
    username: str, password: str, password_hasher: PasswordHasherInterface
):
    if len(username) > 255 or len(password) > 255:
        return None
    if username == ADMIN_USERNAME and password_hasher.check_password(
        password, ADMIN_PASSWORD
    ):
        return AuthUser(username=username)


def create_token(
    data: dict, expires_delta: timedelta | None = None, token_type: str = "access"
):
    to_encode = data.copy()
    to_encode.update({"token_type": token_type})
    to_encode.update({"iss": JWT_ISSUER, "aud": ADMIN_JWT_AUDIENCE})
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    to_encode.update(
        {"jti": str(uuid.uuid4()), "iat": datetime.now(timezone.utc).timestamp()}
    )
    encoded_jwt = jwt.encode(to_encode, ADMIN_JWT_SIGNING_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    return create_token(data, expires_delta, "access")


def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    return create_token(data, expires_delta, "refresh")


async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):
    try:
        payload = jwt.decode(
            token,
            ADMIN_JWT_SIGNING_KEY,
            algorithms=[ALGORITHM],
            audience=ADMIN_JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": JWT_REQUIRED_CLAIMS},
        )
        username = payload.get("sub")
        token_type = payload.get("token_type")
        if username != ADMIN_USERNAME or token_type != "access":
            raise credentials_exception
        token_data = TokenData(username=username, token_type=token_type)
    except InvalidTokenError:
        raise credentials_exception

    return AuthUser(username=token_data.username)


async def validate_refresh_token(refresh_token: str):
    try:
        payload = jwt.decode(
            refresh_token,
            ADMIN_JWT_SIGNING_KEY,
            algorithms=[ALGORITHM],
            audience=ADMIN_JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": JWT_REQUIRED_CLAIMS},
        )
        username = payload.get("sub")
        token_type = payload.get("token_type")
        if username != ADMIN_USERNAME or token_type != "refresh":
            raise credentials_exception
        return TokenData(username=username, token_type=token_type)
    except InvalidTokenError:
        raise credentials_exception


@router.post("/token")
async def login_for_access_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    password_hasher: PasswordHasher,
) -> Token:
    user = authenticate_user(form_data.username, form_data.password, password_hasher)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)

    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    refresh_token = create_refresh_token(
        data={"sub": user.username}, expires_delta=refresh_token_expires
    )

    return Token(
        access_token=access_token, refresh_token=refresh_token, token_type="bearer"
    )


@router.post("/refresh")
async def refresh_access_token(refresh_request: RefreshRequest) -> Token:
    token_data = await validate_refresh_token(refresh_request.refresh_token)

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)

    access_token = create_access_token(
        data={"sub": token_data.username}, expires_delta=access_token_expires
    )
    new_refresh_token = create_refresh_token(
        data={"sub": token_data.username}, expires_delta=refresh_token_expires
    )

    return Token(
        access_token=access_token, refresh_token=new_refresh_token, token_type="bearer"
    )


@router.get("/users/me/")
async def read_users_me(
    current_user: Annotated[AuthUser, Depends(get_current_user)],
) -> AuthUser:
    return current_user
