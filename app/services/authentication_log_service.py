from sqlalchemy.orm import Session
from app.models.authentication_log import AuthenticationLog

def log_authentication_event(
        db: Session,
        username: str,
        event_type: str,
        user_id: int = None,
        ip_address: str = None,
        details: str = None
):
    log = AuthenticationLog(
        user_id=user_id,
        username=username,
        event_type=event_type,
        ip_address=ip_address,
        details=details
        )

    db.add(log)
    db.commit()
    db.refresh(log)