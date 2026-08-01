import jwt
from datetime import datetime, timedelta

from django.conf import settings

from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from .models import User


def generate_access_token(user, is_client=False):
    """
    Generate JWT Access Token
    """
    payload = {
        "id": user.id,
        "is_client": is_client,
        "exp": datetime.utcnow() + timedelta(minutes=60),
        "iat": datetime.utcnow(),
        "type": "access",
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")

def generate_refresh_token(user, is_client=False):
    """
    Generate JWT Refresh Token
    """
    payload = {
        "id": user.id,
        "is_client": is_client,
        "exp": datetime.utcnow() + timedelta(days=7),
        "iat": datetime.utcnow(),
        "type": "refresh",
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")

def decode_token(token):
    """
    Decode JWT Token
    """
    return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])


class JWTAuthentication(BaseAuthentication):
    """
    Custom JWT Authentication
    """

    def authenticate(self, request):
        authorization_header = request.headers.get("Authorization")
        payload = None
        if not authorization_header:
            return None
        try:
            if authorization_header.startswith("Bearer "):
                access_token = authorization_header.split(" ")[1]
                payload = jwt.decode(access_token, settings.SECRET_KEY, algorithms=["HS256"])
            else:
                raise AuthenticationFailed("Invalid token prefix.")

        except jwt.ExpiredSignatureError:
            raise AuthenticationFailed("Access token expired.")

        except IndexError:
            raise AuthenticationFailed("Token missing.")

        except jwt.InvalidTokenError:
            raise AuthenticationFailed("Invalid access token.")

        except Exception as e:
            raise AuthenticationFailed(str(e))

        if payload.get("type") != "access":
            raise AuthenticationFailed("Invalid access token.")

        if payload.get("is_client"):

            # Replace with Client model if you have one
            user = User.objects.filter(
                id=payload["id"],
                is_active=True,
            ).first()

        else:

            user = User.objects.filter(
                id=payload["id"],
                is_active=True,
            ).first()

        if user is None:
            raise AuthenticationFailed("User not found.")

        return (user, payload)