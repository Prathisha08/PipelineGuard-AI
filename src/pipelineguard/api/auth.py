"""
PipelineGuard AI - Authentication & JWT Security
Cross-platform password hashing with PBKDF2-HMAC-SHA256 and HMAC JWT token issuance.
"""

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Optional, Dict, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from .database import get_db
from .models import User, Organization


JWT_SECRET = os.environ.get("PIPELINEGUARD_JWT_SECRET", "pg_jwt_supersecret_change_in_production_key_4488")
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_SECONDS = 86400 * 7  # 7 days

security_bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with random 16-byte salt."""
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return base64.b64encode(salt + key).decode("ascii")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against stored salt + hash."""
    try:
        raw = base64.b64decode(hashed_password.encode("ascii"))
        salt = raw[:16]
        expected_key = raw[16:]
        computed_key = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(expected_key, computed_key)
    except Exception:
        return False


def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _base64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(payload: Dict[str, Any], expires_delta: int = JWT_EXPIRATION_SECONDS) -> str:
    """Issue signed HMAC-SHA256 JWT."""
    header = {"alg": JWT_ALGORITHM, "typ": "JWT"}
    body = dict(payload)
    body["exp"] = int(time.time()) + expires_delta

    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")

    unsigned = f"{_base64url_encode(header_bytes)}.{_base64url_encode(body_bytes)}"
    signature = hmac.new(JWT_SECRET.encode("utf-8"), unsigned.encode("ascii"), hashlib.sha256).digest()

    return f"{unsigned}.{_base64url_encode(signature)}"


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Verify signature and expiration of JWT."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None

        unsigned = f"{parts[0]}.{parts[1]}"
        signature = _base64url_decode(parts[2])
        expected_sig = hmac.new(JWT_SECRET.encode("utf-8"), unsigned.encode("ascii"), hashlib.sha256).digest()

        if not hmac.compare_digest(signature, expected_sig):
            return None

        payload_bytes = _base64url_decode(parts[1])
        payload = json.loads(payload_bytes.decode("utf-8"))

        if payload.get("exp", 0) < time.time():
            return None

        return payload
    except Exception:
        return None


def get_current_user_optional(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Extract authenticated user if bearer token is present."""
    if not auth or not auth.credentials:
        return None

    payload = decode_access_token(auth.credentials)
    if not payload or "sub" not in payload:
        return None

    user = db.query(User).filter(User.id == payload["sub"]).first()
    return user


def get_current_user(
    user: Optional[User] = Depends(get_current_user_optional),
) -> User:
    """Require valid authenticated user."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please provide a valid Bearer token.",
        )
    return user
