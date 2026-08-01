from datetime import datetime, timedelta

from django.conf import settings
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

from .serializers import LoginSerializer, UserSerializer
from .authentication import (
    customer_authenticate,
    generate_access_token,
    generate_refresh_token,
)
from .utils import save_session_logs, get_domain_url
from .models import User


class LoginView(APIView):
    authentication_classes = []
    permission_classes = []

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        response = Response()

        if serializer.is_valid():
            data = serializer.validated_data

            user_resp = customer_authenticate(
                username=data["username"],
                password=data["password"],
            )

            if user_resp["status"]:
                user = user_resp["user"]
                user_serializer = UserSerializer(user)

                access_token = generate_access_token(user)
                refresh_token = generate_refresh_token(user)

                user.is_user_signed_in = True
                user.save()

                max_age = settings.REFRESH_TOKEN_EXPIRY

                cookie_expiry = datetime.strftime(
                    datetime.utcnow() + timedelta(seconds=max_age),
                    "%a, %d-%b-%Y %H:%M:%S GMT",
                )

                response.status_code = status.HTTP_200_OK

                save_session_logs(
                    request=request,
                    user=user,
                    access_token=access_token,
                    refresh_token=refresh_token,
                )

                if request.scheme == "https":
                    response.set_cookie(
                        key="refresh_token",
                        value=refresh_token,
                        httponly=True,
                        secure=True,
                        samesite="None",
                        expires=cookie_expiry,
                        max_age=max_age,
                    )
                else:
                    response.set_cookie(
                        key="refresh_token",
                        value=refresh_token,
                        httponly=True,
                        expires=cookie_expiry,
                        max_age=max_age,
                    )

                user_data = user_serializer.data
                user_data["is_client"] = False

                current_host = get_domain_url(request)

                if user.role_id in [User.SUPER_ADMIN, User.ADMIN]:
                    user_data["ftp_username"] = settings.FTP_USERNAME
                    user_data["ftp_password"] = settings.FTP_PASSWORD

                response.data = {
                    "message": user_resp["message"],
                    "access_token": access_token,
                    "user": user_data,
                    "current_host": current_host,
                }

            else:
                response.status_code = status.HTTP_401_UNAUTHORIZED
                response.data = {
                    "message": user_resp["message"],
                }

        else:
            response.status_code = status.HTTP_400_BAD_REQUEST
            response.data = serializer.errors

        return response