from fastapi import FastAPI,  Depends, HTTPException, Request
from pydantic import BaseModel
from password_service import hash_password, verify_password
from sqlalchemy.orm import Session
from app.database.connection import get_db
from app.models.user import User
from app.core.security import create_access_token, verify_access_token
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.services.authentication_log_service import log_authentication_event
from app.services.security_monitoring_service import get_all_authentication_logs, get_failed_login_attempts, get_failed_attempts_by_ip, detect_suspicious_username_activity, detect_suspicious_ip_activity
from app.services.security_monitoring_service import detect_rapid_failed_logins, detect_rapid_failed_logins_by_ip, detect_password_spraying, detect_account_targeting
from app.schemas.security import AuthenticationLogResponse, FailedLoginAttemptsResponse, FailedAttemptsByIPResponse, SuspiciousUsernameResponse, SuspiciousIPResponse
from app.schemas.security import RapidFailedLoginResponse, RapidFailedLoginIPResponse, PasswordSprayingResponse, AccountTargetingResponse
 
app=FastAPI()
oauth2_scheme = HTTPBearer()

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    token = credentials.credentials
    payload = verify_access_token(token)

    if payload is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    user_id=payload.get("sub")
    if not isinstance(user_id, str) or not user_id.isdigit():
        raise HTTPException(
            status_code=401,
            detail="Invalid token payload",
            headers={"WWW-Authenticate": "Bearer"}
        )
    current_user = db.query(User).filter(User.id == int(user_id)).first()

    if current_user is None:
        raise HTTPException(
            status_code=401,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    return current_user

def get_current_admin(current_user: User = Depends(get_current_user)):
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=403,
            detail="Administrator privileges required"
        )

    return current_user

@app.get("/")
def home():
    return {"message": "Network Authentication Platform is running"}

class UserCreate(BaseModel):
    username: str
    password: str

class UserLogin(BaseModel):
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

@app.post("/login")
def login_user(user: UserLogin,  request: Request, db: Session = Depends(get_db)):

    ip_address = request.client.host if request.client else None

    existing_user = db.query(User).filter(
        User.username == user.username
    ).first()

    if not existing_user:

        log_authentication_event(
            db=db,
            username=user.username,
            event_type="LOGIN_FAILURE",
            user_id=None,
            ip_address=ip_address,
            details="Username does not exist"
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    password_is_valid = verify_password(
        user.password,
        existing_user.hashed_password.encode("utf-8")
    )

    if not password_is_valid:

        log_authentication_event(
            db=db,
            username=user.username,
            event_type="LOGIN_FAILURE",
            user_id=existing_user.id,
            ip_address=ip_address,
            details="Invalid password"
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    access_token = create_access_token(
        data={"sub": str(existing_user.id)}
    )

    log_authentication_event(
        db=db,
        username=user.username,
        event_type="LOGIN_SUCCESS",
        user_id=existing_user.id,
        ip_address=ip_address,
        details="User authenticated successfully"
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

@app.post("/profile")
def get_profile(current_user: User = Depends(get_current_user)):
    return {
        "message": "You are authenticated!",
        "user_id":  current_user.id
    }

@app.get("/security/logs", response_model=list[AuthenticationLogResponse])
def get_security_logs(current_admin: User=Depends(get_current_admin), db: Session=Depends(get_db)):
    return get_all_authentication_logs(db)

@app.get("/security/failed-attempts", response_model=list[FailedLoginAttemptsResponse])
def get_failed_attempts(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return get_failed_login_attempts(db)

@app.get("/security/failed-attempts-by-ip", response_model=list[FailedAttemptsByIPResponse])
def get_failed_attempts_by_ip_endpoint(current_admin: User=Depends(get_current_admin), db: Session = Depends(get_db)):
    return get_failed_attempts_by_ip(db)

@app.get("/security/suspicious-usernames", response_model=list[SuspiciousUsernameResponse])
def get_suspicious_usernames(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_suspicious_username_activity(db)

@app.get("/security/suspicious-ip_addresses", response_model=list[SuspiciousIPResponse])
def get_suspicious_ip_addresses(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_suspicious_ip_activity(db)

@app.get("/security/rapid-failed-logins", response_model=list[RapidFailedLoginResponse])
def get_rapid_failed_logins(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_rapid_failed_logins(db)

@app.get("/security/rapid-failed-ip-logins", response_model=list[RapidFailedLoginIPResponse])
def get_rapid_failed_logins_by_ip(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_rapid_failed_logins_by_ip(db)

@app.get("/security/password-spraying", response_model=list[PasswordSprayingResponse])
def get_password_spraying_activity(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_password_spraying(db)

@app.get("/security/account-targeting", response_model=list[AccountTargetingResponse])
def get_account_targeting(current_admin: User = Depends(get_current_admin), db: Session = Depends(get_db)):
    return detect_account_targeting(db)