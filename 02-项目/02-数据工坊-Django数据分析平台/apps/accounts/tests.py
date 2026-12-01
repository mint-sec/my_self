from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse


class AccountsFlowTests(TestCase):
    def setUp(self):
        self.password = "SafePass123!"
        self.user = User.objects.create_user(
            username="alice",
            email="alice@example.com",
            password=self.password,
        )

    def test_register_creates_user_and_logs_in(self):
        response = self.client.post(
            reverse("accounts:register"),
            {
                "username": "newuser",
                "email": "newuser@example.com",
                "password1": "ComplexPass123!",
                "password2": "ComplexPass123!",
            },
        )

        self.assertRedirects(response, reverse("workspace:dashboard"))
        self.assertTrue(User.objects.filter(username="newuser").exists())
        self.assertEqual(self.client.session.get("_auth_user_id"), str(User.objects.get(username="newuser").id))

    def test_login_allows_valid_credentials(self):
        response = self.client.post(
            reverse("accounts:login"),
            {"username": "alice", "password": self.password},
        )

        self.assertRedirects(response, reverse("workspace:dashboard"))
        self.assertEqual(self.client.session.get("_auth_user_id"), str(self.user.id))

    def test_protected_page_redirects_to_login(self):
        response = self.client.get(reverse("workspace:dashboard"))

        self.assertRedirects(
            response,
            f"{reverse('accounts:login')}?next={reverse('workspace:dashboard')}",
        )

    def test_homepage_contains_admin_login_entry(self):
        response = self.client.get(reverse("workspace:home"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, reverse("admin:login"))

    def test_homepage_hides_admin_login_for_authenticated_user(self):
        self.client.login(username="alice", password=self.password)
        response = self.client.get(reverse("workspace:home"))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, reverse("admin:login"))

    def test_settings_page_requires_login_and_renders_for_authenticated_user(self):
        anonymous_response = self.client.get(reverse("accounts:settings"))
        self.assertRedirects(
            anonymous_response,
            f"{reverse('accounts:login')}?next={reverse('accounts:settings')}",
        )

        self.client.login(username="alice", password=self.password)
        response = self.client.get(reverse("accounts:settings"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "账号设置")

    def test_logout_requires_post_and_clears_session(self):
        self.client.login(username="alice", password=self.password)

        get_response = self.client.get(reverse("accounts:logout"))
        self.assertEqual(get_response.status_code, 405)

        post_response = self.client.post(reverse("accounts:logout"))
        self.assertRedirects(post_response, reverse("workspace:home"))
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_deactivate_marks_user_inactive_and_blocks_future_login(self):
        self.client.login(username="alice", password=self.password)

        response = self.client.post(reverse("accounts:deactivate"))

        self.assertRedirects(response, reverse("workspace:home"))
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        login_ok = self.client.login(username="alice", password=self.password)
        self.assertFalse(login_ok)
