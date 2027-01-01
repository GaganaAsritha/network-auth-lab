from sqlalchemy.orm import Session
from app.models.authentication_log import AuthenticationLog
from datetime import datetime, timedelta, timezone
from app.core.config import USERNAME_SUSPICIOUS_THRESHOLD, USERNAME_HIGH_RISK_THRESHOLD, IP_SUSPICIOUS_THRESHOLD, IP_HIGH_RISK_THRESHOLD, PASSWORD_SPRAYING_USERNAME_THRESHOLD, PASSWORD_SPRAYING_TIME_WINDOW_SECONDS
from app.core.config import RAPID_LOGIN_ATTEMPT_THRESHOLD, RAPID_LOGIN_TIME_WINDOW_SECONDS, IP_RAPID_LOGIN_ATTEMPT_THRESHOLD, IP_RAPID_LOGIN_TIME_WINDOW_SECONDS, ACCOUNT_TARGETING_IP_THRESHOLD, ACCOUNT_TARGETING_TIME_WINDOW_SECONDS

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

def classify_risk(count, suspicious_threshold, high_risk_threshold):
    if count >= high_risk_threshold:
        return "HIGH_RISK"
    elif count >= suspicious_threshold:
        return "SUSPICIOUS"
    else:
        return "NORMAL"

def detect_suspicious_username_activity(db: Session):
    username_attempts = get_failed_login_attempts(db)
    suspicious_activity = []

    for attempt in username_attempts:
        risk_level = classify_risk(
            attempt["failed_attempts"],
            USERNAME_SUSPICIOUS_THRESHOLD,
            USERNAME_HIGH_RISK_THRESHOLD
        )

        if risk_level != "NORMAL":
            suspicious_activity.append({
                "username": attempt["username"],
                "failed_attempts": attempt["failed_attempts"],
                "risk_level": risk_level,
                "priority": assign_priority(risk_level),
                "detection_type": "SUSPICIOUS_USERNAME_ACTIVITY",
                "description": "Multiple failed login attempts detected for this username within the monitoring window."
            })

    return suspicious_activity

def detect_suspicious_ip_activity(db: Session):
    ip_attempts = get_failed_attempts_by_ip(db)
    suspicious_activity = []

    for attempt in ip_attempts:
        risk_level = classify_risk(
            attempt["failed_attempts"],
            IP_SUSPICIOUS_THRESHOLD,
            IP_HIGH_RISK_THRESHOLD
        )

        if risk_level != "NORMAL":
            suspicious_activity.append({
                "ip_address": attempt["ip_address"],
                "failed_attempts": attempt["failed_attempts"],
                "risk_level": risk_level,
                "priority": assign_priority(risk_level),
                "detection_type": "SUSPICIOUS_IP_ACTIVITY",
                "description": "Multiple failed login attempts detected from this IP address within the monitoring window."
            })

    return suspicious_activity

def assign_priority(risk_level):
    if risk_level == "HIGH_RISK":
        return "CRITICAL"
    elif risk_level == "SUSPICIOUS":
        return "MEDIUM"
    else:
        return "LOW"

def detect_rapid_failed_logins(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window = current_time-timedelta(seconds = RAPID_LOGIN_TIME_WINDOW_SECONDS)

    failed_attempts = db.query(AuthenticationLog).filter(
        AuthenticationLog.event_type == "LOGIN_FAILURE",
        AuthenticationLog.timestamp >= time_window
    ).all()

    attempt_counts = {}

    for attempt in failed_attempts:
        attempt_counts[attempt.username] = attempt_counts.get(attempt.username, 0) + 1

    rapid_activity = []

    for username, count in attempt_counts.items():
        if count >= RAPID_LOGIN_ATTEMPT_THRESHOLD:
            rapid_activity.append({
                "username": username,
                "failed_attempts": count,
                "detection_type": "RAPID_FAILED_LOGINS",
                "description": "Multiple failed login attempts detected for this username within 60 seconds."
            })
    return rapid_activity

def detect_rapid_failed_logins_by_ip(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window = current_time-timedelta(seconds = IP_RAPID_LOGIN_TIME_WINDOW_SECONDS)

    failed_attempts = db.query(AuthenticationLog).filter(
        AuthenticationLog.event_type == "LOGIN_FAILURE",
        AuthenticationLog.timestamp >= time_window,
        AuthenticationLog.ip_address.isnot(None)
        ).all()

    attempt_counts = {}

    for attempt in failed_attempts:
        attempt_counts[attempt.ip_address] = attempt_counts.get(attempt.ip_address, 0) + 1

    rapid_activity = []

    for ip_address, count in attempt_counts.items():
        if count >= IP_RAPID_LOGIN_ATTEMPT_THRESHOLD:
            rapid_activity.append({
                "ip_address": ip_address,
                "failed_attempts": count,
                "detection_type": "RAPID_FAILED_LOGINS_BY_IP",
                "description": "Multiple failed login attempts detected from this IP address within the configured time window."
            })

    return rapid_activity

def detect_password_spraying(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window = current_time - timedelta(seconds = PASSWORD_SPRAYING_TIME_WINDOW_SECONDS)

    failed_attempts = db.query(AuthenticationLog).filter(
        AuthenticationLog.event_type == "LOGIN_FAILURE",
        AuthenticationLog.timestamp >= time_window,
        AuthenticationLog.ip_address.isnot(None)
    ).all()

    ip_usernames = {}

    for attempt in failed_attempts:
        if attempt.ip_address not in ip_usernames:
            ip_usernames[attempt.ip_address] = set()

        ip_usernames[attempt.ip_address].add(attempt.username)

    suspicious_ips = []

    for ip_address, usernames in ip_usernames.items():
        if len(usernames) >= PASSWORD_SPRAYING_USERNAME_THRESHOLD:
            suspicious_ips.append({
                "ip_address": ip_address,
                "unique_usernames": len(usernames),
                "detection_type": "PASSWORD_SPRAYING",
                "description": "Multiple usernames targeted with failed login attempts from the same IP address within the monitoring window."
            })

    return suspicious_ips

def detect_account_targeting(db: Session):
    current_time = datetime.now(timezone.utc)
    time_window = current_time - timedelta(seconds = ACCOUNT_TARGETING_TIME_WINDOW_SECONDS)

    failed_attempts = db.query(AuthenticationLog).filter(
        AuthenticationLog.event_type == "LOGIN_FAILURE",
        AuthenticationLog.timestamp >= time_window,
        AuthenticationLog.ip_address.isnot(None)
    ).all()

    username_ips = {}

    for attempt in failed_attempts:
        if attempt.username not in username_ips:
            username_ips[attempt.username] = set()

        username_ips[attempt.username].add(attempt.ip_address)

    targeted_accounts = []

    for username, ip_addressess in username_ips.items():
        if len(ip_addressess) >= ACCOUNT_TARGETING_IP_THRESHOLD:
            targeted_accounts.append({
                "username": username,
                "unique_ip_addresses": len(ip_addressess),
                "detection_type": "ACCOUNT_TARGETING",
                "description": "Multiple distinct IP addressess attempted to access the same username within the monitoring window."
            })

    return targeted_accounts