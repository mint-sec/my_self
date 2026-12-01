from django.urls import path

from .views import deactivate_view, login_view, logout_view, register_view, settings_view

app_name = "accounts"

urlpatterns = [
    path("login/", login_view, name="login"),
    path("register/", register_view, name="register"),
    path("settings/", settings_view, name="settings"),
    path("logout/", logout_view, name="logout"),
    path("deactivate/", deactivate_view, name="deactivate"),
]
