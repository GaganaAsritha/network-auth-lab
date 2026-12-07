import bcrypt

def hash_password(password: str) -> bytes:
    salt=bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt)

def verify_password(password, hashed_password) -> bool:
    password_bytes = password.encode("utf-8")
    return bcrypt.checkpw(password_bytes, hashed_password)
