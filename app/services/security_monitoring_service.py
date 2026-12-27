from sqlalchemy.orm import Session
from app.models.authentication_log import AuthenticationLog

def get_all_authentication_logs(db: Session):
    return db.query(AuthenticationLog).order_by(AuthenticationLog.timestamp.desc()).all()

