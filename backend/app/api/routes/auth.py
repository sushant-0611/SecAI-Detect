from fastapi import APIRouter, Depends, HTTPException, status
from datetime import datetime
from app.database.mongodb import get_database, to_object_id
from app.core.security import get_password_hash, verify_password, create_access_token
from app.schemas.auth import UserCreate, UserLogin, Token, UserResponse
from app.dependencies.auth import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", response_model=Token)
def register(user_in: UserCreate):
    db = get_database()
    existing_user = db.users.find_one({"email": user_in.email})
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already registered."
        )

    hashed_password = get_password_hash(user_in.password)
    user_doc = {
        "name": user_in.name,
        "email": user_in.email,
        "password_hash": hashed_password,
        "role": user_in.role or "developer",
        "is_active": True,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow()
    }
    result = db.users.insert_one(user_doc)
    user_id = str(result.inserted_id)

    access_token = create_access_token(data={"sub": user_id})
    user_response = UserResponse(
        id=user_id,
        name=user_in.name,
        email=user_in.email,
        role=user_in.role or "developer",
        is_active=True,
        created_at=user_doc["created_at"]
    )
    return Token(access_token=access_token, token_type="bearer", user=user_response)

@router.post("/login", response_model=Token)
def login(user_in: UserLogin):
    db = get_database()
    user = db.users.find_one({"email": user_in.email})
    if not user or not verify_password(user_in.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = str(user.get("_id"))
    access_token = create_access_token(data={"sub": user_id})
    user_response = UserResponse(
        id=user_id,
        name=user.get("name"),
        email=user.get("email"),
        role=user.get("role", "developer"),
        is_active=user.get("is_active", True),
        created_at=user.get("created_at", datetime.utcnow())
    )
    return Token(access_token=access_token, token_type="bearer", user=user_response)

@router.get("/me", response_model=UserResponse)
def read_users_me(current_user: dict = Depends(get_current_user)):
    user_id = str(current_user.get("_id"))
    return UserResponse(
        id=user_id,
        name=current_user.get("name"),
        email=current_user.get("email"),
        role=current_user.get("role", "developer"),
        is_active=current_user.get("is_active", True),
        created_at=current_user.get("created_at", datetime.utcnow())
    )
