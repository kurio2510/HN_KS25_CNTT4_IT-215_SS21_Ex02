from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError, ExpiredSignatureError

SECRET_KEY = "my-secret-key"
ALGORITHM = "HS256"

def create_access_token(data: dict, expires_minutes: int) -> str:
    payload = {
        **data,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except ExpiredSignatureError:
        raise ValueError("Token đã hết hạn")
    except JWTError:
        raise ValueError("Token không hợp lệ")


# Test
token = create_access_token(
    data={
        "sub": "student01@gmail.com",
        "user_id": 1,
        "role": "student"
    },
    expires_minutes=30
)

print(token)
print(decode_access_token(token))

# 1. Ba phần của JWT là gì?
# JWT gồm 3 phần:
# Header.Payload.Signature

# 2. Payload có được mã hóa để che giấu dữ liệu không?
# Không
# Payload chỉ được Base64URL encode, không phải mã hóa

# 3. Signature có vai trò gì?
# Signature giúp server kiểm tra:
# Token có được tạo bởi người biết SECRET_KEY hay không
# Payload có bị sửa sau khi token được tạo hay không

# 4. Nếu người dùng tự sửa role trong Payload thì sao?
# Ví dụ token ban đầu:
# {
#     "user_id": 1,
#     "role": "student"
# }
# Người dùng sửa thành:
# {
#     "user_id": 1,
#     "role": "admin"
# }
# thì Signature không còn khớp với Payload mới
# Khi chạy:
# jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
# JWT sẽ phát hiện chữ ký không hợp lệ và phát sinh JWTError
# Vì vậy người dùng không thể tự sửa role thành admin mà vẫn có một token hợp lệ