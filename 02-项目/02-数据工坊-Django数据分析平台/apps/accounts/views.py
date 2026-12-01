from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .forms import LoginForm, RegisterForm


def get_safe_redirect(request, fallback: str) -> str:
    candidate = request.POST.get("next") or request.GET.get("next") or ""
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return fallback


def login_view(request):
    if request.user.is_authenticated:
        return redirect("workspace:dashboard")

    form = LoginForm(request, data=request.POST or None)
    if request.method == "POST" and form.is_valid():
        login(request, form.get_user())
        messages.success(request, "登录成功，欢迎回来。")
        next_url = get_safe_redirect(request, "workspace:dashboard")
        return redirect(next_url)

    return render(request, "accounts/login.html", {"form": form})


def register_view(request):
    if request.user.is_authenticated:
        return redirect("workspace:dashboard")

    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        login(request, user)
        messages.success(request, "注册成功，已自动登录。")
        return redirect("workspace:dashboard")

    return render(request, "accounts/register.html", {"form": form})


@login_required(login_url="accounts:login")
def settings_view(request):
    return render(request, "accounts/settings.html")


@login_required(login_url="accounts:login")
@require_POST
def logout_view(request):
    logout(request)
    messages.info(request, "你已安全退出登录。")
    return redirect("workspace:home")


@login_required(login_url="accounts:login")
@require_POST
def deactivate_view(request):
    user = request.user
    user.is_active = False
    user.save(update_fields=["is_active"])
    logout(request)
    messages.warning(request, "账号已注销，当前登录状态已清除。")
    return redirect("workspace:home")
