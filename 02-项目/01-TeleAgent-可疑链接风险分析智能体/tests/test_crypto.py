"""加密基元测试：Fernet 用户 key 加密、PBKDF2 密码哈希、HS256 JWT。"""

from __future__ import annotations

import time

import pytest

from app.crypto import (
    CryptoError,
    decrypt_value,
    encrypt_value,
    fernet_from_master,
    generate_master_key,
    hash_password,
    jwt_sign,
    jwt_verify,
    mask_secret,
    verify_password,
)


class TestFernet:
    def test_roundtrip(self):
        f = fernet_from_master(generate_master_key())
        token = encrypt_value(f, "vt-key-abc123def456")
        assert token != "vt-key-abc123def456"
        assert decrypt_value(f, token) == "vt-key-abc123def456"

    def test_wrong_master_key_fails(self):
        token = encrypt_value(fernet_from_master(generate_master_key()), "secret")
        other = fernet_from_master(generate_master_key())
        with pytest.raises(CryptoError):
            decrypt_value(other, token)

    def test_invalid_master_key_rejected(self):
        with pytest.raises(CryptoError):
            fernet_from_master("not-a-fernet-key")
        with pytest.raises(CryptoError):
            fernet_from_master("")

    def test_empty_plaintext_rejected(self):
        f = fernet_from_master(generate_master_key())
        with pytest.raises(CryptoError):
            encrypt_value(f, "")

    def test_generated_keys_unique(self):
        assert generate_master_key() != generate_master_key()


class TestPasswordHash:
    def test_hash_and_verify(self):
        stored = hash_password("correct horse battery")
        assert "correct horse battery" not in stored
        assert stored.startswith("pbkdf2_sha256$")
        assert verify_password("correct horse battery", stored) is True

    def test_wrong_password(self):
        stored = hash_password("right-password-1")
        assert verify_password("wrong-password-1", stored) is False

    def test_salt_uniqueness(self):
        # 同一密码两次哈希结果不同（随机盐）
        assert hash_password("same-password-1") != hash_password("same-password-1")

    def test_malformed_stored_rejected(self):
        assert verify_password("x" * 12, "garbage") is False
        assert verify_password("x" * 12, "") is False
        assert verify_password("x" * 12, "bcrypt$1$abc$def") is False

    def test_short_password_rejected(self):
        with pytest.raises(ValueError):
            hash_password("short")

    def test_low_iterations_rejected(self):
        with pytest.raises(ValueError):
            hash_password("valid-password-1", iterations=100)


class TestJwt:
    SECRET = "jwt-test-secret-0123456789"

    def test_sign_and_verify(self):
        token = jwt_sign({"sub": 42, "username": "alice"}, self.SECRET, 60)
        payload = jwt_verify(token, self.SECRET)
        assert payload is not None
        assert payload["sub"] == 42
        assert payload["username"] == "alice"
        assert payload["exp"] > time.time()

    def test_expired_token(self):
        token = jwt_sign({"sub": 1}, self.SECRET, -10)  # 已过期
        assert jwt_verify(token, self.SECRET) is None

    def test_wrong_secret(self):
        token = jwt_sign({"sub": 1}, self.SECRET, 60)
        assert jwt_verify(token, "other-secret-0123456789") is None

    def test_tampered_payload(self):
        token = jwt_sign({"sub": 1}, self.SECRET, 60)
        h, p, s = token.split(".")
        # 篡改 payload（把 sub 改成 999）
        import base64
        import json

        decoded = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        decoded["sub"] = 999
        tampered = base64.urlsafe_b64encode(
            json.dumps(decoded).encode()
        ).rstrip(b"=").decode()
        assert jwt_verify(f"{h}.{tampered}.{s}", self.SECRET) is None

    def test_malformed_tokens(self):
        assert jwt_verify("", self.SECRET) is None
        assert jwt_verify("not.a.jwt", self.SECRET) is None
        assert jwt_verify("a.b", self.SECRET) is None
        assert jwt_verify("....", self.SECRET) is None

    def test_short_secret_rejected(self):
        with pytest.raises(CryptoError):
            jwt_sign({"sub": 1}, "short", 60)


class TestMaskSecret:
    def test_masks_middle(self):
        m = mask_secret("abcdefghijklmnop")
        assert m == "abc****mnop"
        assert "defghijkl" not in m

    def test_short_value_fully_masked(self):
        assert mask_secret("abc") == "****"
        assert mask_secret("") is None
