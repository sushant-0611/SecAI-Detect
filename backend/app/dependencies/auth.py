from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from app.core.security import decode_access_token
from app.database.mongodb import get_database, to_object_id

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    payload = decode_access_token(token)
    if payload is None:
        raise credentials_exception

    user_id: str = payload.get("sub")
    if user_id is None:
        raise credentials_exception

    db = get_database()
    user = db.users.find_one({"_id": to_object_id(user_id)})
    if user is None:
        # Check by email if sub was email
        user = db.users.find_one({"email": user_id})

    if user is None:
        raise credentials_exception

    if not user.get("is_active", True):
        raise HTTPException(status_code=400, detail="Inactive user")

    return user
