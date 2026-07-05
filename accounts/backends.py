from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend
from django.db.models import Q


class EmailOrUsernameModelBackend(ModelBackend):
    """Authenticate with either username or email (case-insensitive)."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        UserModel = get_user_model()
        if username is None:
            username = kwargs.get(UserModel.USERNAME_FIELD)
        if username is None or password is None:
            return None

        try:
            # Allow login with either username or email.
            user = UserModel.objects.get(
                Q(username__iexact=username) | Q(email__iexact=username)
            )
        except UserModel.DoesNotExist:
            # Run the default hasher once to keep timing consistent with the
            # "user found" path (mitigates username enumeration via timing).
            UserModel().set_password(password)
            return None
        except UserModel.MultipleObjectsReturned:
            # Email isn't unique, so a value could match several accounts. An
            # exact username match is unambiguous; prefer it. Otherwise the
            # login is ambiguous and we refuse it rather than guess.
            user = UserModel.objects.filter(username__iexact=username).first()
            if user is None:
                return None

        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None
