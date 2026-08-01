class UserManager(BaseUserManager):

    def create_user(
        self,
        email,
        username,
        first_name,
        last_name,
        mobile_number,
        role_id,
        password=None,
    ):
        """
        Creates and saves a user.
        """
        if not email:
            raise ValueError("Users must have an email address")

        if not username:
            raise ValueError("Users must have a username")

        if role_id is None:
            raise ValueError("Role is required")

        user = self.model(
            email=self.normalize_email(email),
            username=username,
            first_name=first_name,
            last_name=last_name,
            mobile_number=mobile_number,
            role_id=role_id,
        )

        user.set_password(password)
        user.is_active = True

        user.save(using=self._db)
        return user

    def create_superuser(
        self,
        email,
        username,
        first_name,
        last_name,
        mobile_number,
        password=None,
    ):
        """
        Creates and saves a superuser.
        """
        user = self.create_user(
            email=email,
            username=username,
            first_name=first_name,
            last_name=last_name,
            mobile_number=mobile_number,
            role_id=User.SUPER_ADMIN,
            password=password,
        )

        user.is_staff = True
        user.is_superuser = True
        user.is_active = True

        user.save(using=self._db)
        return user
        
class User(AbstractBaseUser, PermissionsMixin):

    SUPER_ADMIN = 1
    ADMIN = 2

    ROLE_CHOICES = (
        (SUPER_ADMIN, "Super Admin"),
        (ADMIN, "Admin"),
    )

    role = models.PositiveSmallIntegerField(
        choices=ROLE_CHOICES,
        default=ADMIN
    )

    email = models.EmailField(unique=True)
    username = models.CharField(max_length=255, unique=True)
    first_name = models.CharField(max_length=255)
    last_name = models.CharField(max_length=255)
    address = models.TextField(blank=True, null=True)
    country_code = models.CharField(max_length=10, blank=True, null=True)
    mobile_number = models.CharField(max_length=15, unique=True)

    is_staff = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.IntegerField(blank=True, null=True)

    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.IntegerField(blank=True, null=True)

    objects = UserManager()

    USERNAME_FIELD = "email"

    REQUIRED_FIELDS = [
        "username",
        "first_name",
        "last_name",
        "mobile_number",
    ]

    class Meta:
        db_table = "user_accounts"

    def __str__(self):
        return self.email