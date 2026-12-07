from password_service import hash_password, verify_password

password = "abc123"
hashed_password=hash_password(password)
print(verify_password(password,hashed_password))

password2 = "cdf12"
print(verify_password(password2,hashed_password))