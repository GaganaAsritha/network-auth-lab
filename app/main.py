from fastapi import FastAPI,  Depends, HTTPException
from pydantic import BaseModel
from password_service import hash_password
from sqlalchemy.orm import Session
from app.database.connection import get_db
from app.models.user import User

app=FastAPI()

@app.get("/")
def home():
    return {"message": "Network Authentication Platform is running"}

class UserCreate(BaseModel):
    username: str
    password: str

@app.post("/register")
def register_user(user: UserCreate, db: Session = Depends(get_db)):

    existing_user = db.query(User).filter(User.username == user.username).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Username already exists"
        )
    
    hashed_password = hash_password(user.password)
    new_user = User(
        username=user.username,
        hashed_password=hashed_password.decode("utf-8")
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {
        "message": "User registered successfully!",
        "user_id": new_user.id,
        "username": new_user.username
    }