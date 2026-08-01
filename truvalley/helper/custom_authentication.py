import jwt
from datetime import datetime, timedelta

from django.conf import settings

ACCESS_TOKEN_EXPIRY = 60          # minutes
REFRESH_TOKEN_EXPIRY = 7          # days


def generate_access_token(user, is_client=False):
    payload = {
        "id": user.id,
        "is_client": is_client,
        "type": "access",
        "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRY),
        "iat": datetime.utcnow(),
    }

    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm="HS256"
    )


def generate_refresh_token(user, is_client=False):
    payload = {
        "id": user.id,
        "is_client": is_client,
        "type": "refresh",
        "exp": datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRY),
        "iat": datetime.utcnow(),
    }

    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm="HS256"
    )