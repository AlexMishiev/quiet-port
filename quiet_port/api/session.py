"""Owner session cookie and shared unlock/import/export rate limit."""
import secrets
import time
from fastapi import HTTPException

COOKIE = "quiet-port-session"


class LocalSession:
    def __init__(self, vault):
        self.vault = vault
        self.token = None
        self.next_attempt = 0

    def authorized(self, request):
        token = request.cookies.get(COOKIE, "")
        return bool(self.token and token and secrets.compare_digest(token, self.token) and self.vault.data is not None)

    def require(self, request):
        if not self.authorized(request):
            raise HTTPException(401, "Хранилище заблокировано")

    def throttle(self):
        now = time.monotonic()
        if now < self.next_attempt:
            raise HTTPException(429, "Повтори через пару секунд")
        self.next_attempt = now + 2

    def open(self, response):
        self.token = secrets.token_urlsafe(48)
        response.set_cookie(COOKIE, self.token, httponly=True, samesite="strict", path="/")

    def close(self, response):
        self.token = None
        response.delete_cookie(COOKIE)
