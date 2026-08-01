from django.db.models import Q


def customer_authenticate(username=None, password=None, is_client=False):
    user_resp = {}

    if "@" in username:
        kwargs = {"email": username}
    else:
        kwargs = {"username": username}

    try:
        # if is_client:
        #     my_user = User.objects.using("client-db").get(
        #         Q(**kwargs) & Q(is_active=True)
        #     )
        # else:
        my_user = User.objects.get(
            Q(**kwargs) & Q(is_active=True)
        )

    except User.DoesNotExist:
        user_resp["status"] = False
        user_resp["message"] = (
            "This account is not registered with us. "
            "Please contact the administrator."
        )
        user_resp["user"] = None
        return user_resp

    # Account inactive
    if not my_user.is_active:
        user_resp["status"] = False
        user_resp["message"] = (
            "Your account is deactivated or suspended by the system administrator. "
            "Please contact our support team to recover your account."
        )
        user_resp["user"] = my_user
        return user_resp

    # Password validation
    if not my_user.check_password(password):
        user_resp["status"] = False
        user_resp["message"] = "Invalid email/username or password."
        user_resp["user"] = None
        return user_resp

    # Login success
    user_resp["status"] = True
    user_resp["message"] = "You are logged in successfully."
    user_resp["user"] = my_user

    return user_resp