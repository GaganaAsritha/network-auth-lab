from pydantic import BaseModel
from datetime import datetime

class AuthenticationLogResponse(BaseModel):

    model_config = {"from_attributes": True}

    id: int
    user_id: int | None
    username: str
    event_type: str
    ip_address: str | None
    timestamp: datetime
    details: str | None

class FailedLoginAttemptsResponse(BaseModel):
    username: str
    failed_attempts: int

class FailedAttemptsByIPResponse(BaseModel):
    ip_address: str
    failed_attempts: int

class SuspiciousUsernameResponse(BaseModel):
    username: str
    failed_attempts: int
    risk_level: str
    priority: str
    detection_type: str
    description: str

class SuspiciousIPResponse(BaseModel):
    ip_address: str
    failed_attempts: int
    risk_level: str
    priority: str
    detection_type: str
    description: str

class RapidFailedLoginResponse(BaseModel):
    username: str
    failed_attempts: int
    detection_type: str
    description: str

class RapidFailedLoginIPResponse(BaseModel):
    ip_address: str
    failed_attempts: int
    detection_type: str
    description: str

class PasswordSprayingResponse(BaseModel):
    ip_address: str
    unique_usernames: int
    detection_type: str
    description: str

class AccountTargetingResponse(BaseModel):
    username: str
    unique_ip_addresses: int
    detection_type: str
    description: str