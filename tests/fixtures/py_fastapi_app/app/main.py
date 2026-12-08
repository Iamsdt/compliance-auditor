import logging

from fastapi import FastAPI
from pydantic import BaseModel, EmailStr

from .security import hash_password

logger = logging.getLogger(__name__)
app = FastAPI()


class UserIn(BaseModel):
    email: EmailStr
    phone: str
    date_of_birth: str
    password: str


@app.post("/users")
def create_user(user: UserIn):
    logger.info("creating user %s", user.email)
    return {"email": user.email, "password_hash": hash_password(user.password)}


@app.get("/users/{user_id}")
def get_user(user_id: int):
    return {"id": user_id}


@app.patch("/users/{user_id}")
def update_user(user_id: int, user: UserIn):
    return {"id": user_id, "email": user.email}
