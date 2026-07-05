from django.urls import path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("users", views.UserViewSet, basename="user")

urlpatterns = [
    path("token/", views.CleanTokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("token/refresh/", views.CleanTokenRefreshView.as_view(), name="token_refresh"),
    path("register/", views.RegisterView.as_view(), name="register"),
    path("settings/", views.SiteSettingsView.as_view(), name="settings"),
    path("me/", views.MeView.as_view(), name="me"),
    path("me/password/", views.PasswordChangeView.as_view(), name="me-password"),
    path("passkey/credentials/", views.PasskeyCredentialListView.as_view()),
    path("passkey/credentials/<int:pk>/", views.PasskeyCredentialListView.as_view()),
    path("passkey/register/options/", views.PasskeyRegisterOptionsView.as_view()),
    path("passkey/register/verify/", views.PasskeyRegisterVerifyView.as_view()),
    path("passkey/login/options/", views.PasskeyLoginOptionsView.as_view()),
    path("passkey/login/verify/", views.PasskeyLoginVerifyView.as_view()),
]

urlpatterns += router.urls
