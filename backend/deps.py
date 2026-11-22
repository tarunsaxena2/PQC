"""FastAPI dependencies shared by the routers."""
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from . import models
from .db import get_db
from .security import decode_token

_bearer = HTTPBearer(auto_error=False)      # shows an "Authorize" button in /docs


def _unauthorized(detail="not authenticated"):
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail,
                         headers={"WWW-Authenticate": "Bearer"})


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(_bearer),
                     db: Session = Depends(get_db)) -> models.User:
    """The logged-in user, from the `Authorization: Bearer <token>` header. 401 otherwise
    (the frontend logs the user out on a 401)."""
    if creds is None:
        raise _unauthorized()
    try:
        user_id = int(decode_token(creds.credentials)["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise _unauthorized("invalid or expired token")
    user = db.get(models.User, user_id)
    if user is None:
        raise _unauthorized("user no longer exists")
    return user
