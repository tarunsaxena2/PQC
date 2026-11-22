"""Auth endpoints. MOCK on Day 1 (any signup works); real bcrypt + JWT on Day 2."""
from fastapi import APIRouter, status

from ..schemas import LoginRequest, SignupRequest, TokenResponse, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/signup", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def signup(body: SignupRequest):
    return UserOut(id=1, email=body.email)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest):
    return TokenResponse(access_token="mock-token")
