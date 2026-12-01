from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User


class BaseStyledFormMixin:
    """Attach shared CSS classes and placeholders to auth forms."""

    field_order = []

    def apply_common_styles(self) -> None:
        for name, field in self.fields.items():
            css_class = field.widget.attrs.get("class", "")
            field.widget.attrs["class"] = f"{css_class} form-control".strip()
            if not field.widget.attrs.get("placeholder"):
                field.widget.attrs["placeholder"] = field.label


class RegisterForm(BaseStyledFormMixin, UserCreationForm):
    email = forms.EmailField(label="邮箱", required=True)

    class Meta:
        model = User
        fields = ["username", "email", "password1", "password2"]
        labels = {
            "username": "用户名",
            "password1": "密码",
            "password2": "确认密码",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.apply_common_styles()

    def save(self, commit=True):
        user = super().save(commit=False)
        user.email = self.cleaned_data["email"]
        if commit:
            user.save()
        return user


class LoginForm(BaseStyledFormMixin, AuthenticationForm):
    username = forms.CharField(label="用户名")
    password = forms.CharField(label="密码", strip=False, widget=forms.PasswordInput)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.apply_common_styles()
