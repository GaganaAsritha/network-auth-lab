from sqlalchemy.orm import Session
from app.models.authentication_log import AuthenticationLog
from datetime import datetime, timedelta, timezone

def get_all_authentication_logs(db: Session):
    return db.query(AuthenticationLog).order_by(AuthenticationLog.timestamp.desc()).all()

def get_failed_login_attempts(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window = current_time - timedelta(minutes=10)

    failed_attempts = db.query(AuthenticationLog).filter(AuthenticationLog.event_type == "LOGIN_FAILURE", AuthenticationLog.timestamp >= time_window).all()
    attempt_counts = {}

    for attempt in failed_attempts:
        attempt_counts[attempt.username] = attempt_counts.get(attempt.username, 0) + 1

    return [{"username": username, "failed_attempts": count} for username, count in attempt_counts.items()]

def get_failed_attempts_by_ip(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window =   current_time - timedelta(minutes=10)

    failed_attempts = db.query(AuthenticationLog).filter(AuthenticationLog.event_type == "LOGIN_FAILURE", AuthenticationLog.timestamp >= time_window, AuthenticationLog.ip_address.isnot(None)).all()
    ip_counts = {}

    for attempt in failed_attempts:
        ip_counts[attempt.ip_address] = ip_counts.get(attempt.ip_address, 0) + 1

    return [{"ip_address": ip, "failed_attempts": count} for ip, count in ip_counts.items()]
