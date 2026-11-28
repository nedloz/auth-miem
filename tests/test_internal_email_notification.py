import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app import mail, security
from app.database import get_db
from app.routers import internal


PATH = "/internal/notifications/email"
HEADERS = {"X-Caller-Identity": "db-svc"}


@pytest.fixture
def scenario(monkeypatch):
    monkeypatch.setattr(security, "INTERNAL_AUTH_MODE", "mtls")
    users = MagicMock()
    users.begin.return_value = AsyncMock()
    users.scalar = AsyncMock(return_value="verified@example.org")
    templates = AsyncMock()
    template_connection = AsyncMock()
    template_connection.__aenter__.return_value = templates
    templates.execute.return_value = MagicMock()
    templates.execute.return_value.first.return_value = SimpleNamespace(
        subject_template="Уведомление", body_html="<p>Здравствуйте, {name}!</p>",
    )
    smtp = AsyncMock()
    monkeypatch.setattr(mail, "AsyncSessionLocal", lambda: template_connection)
    monkeypatch.setattr(mail, "send_email", smtp)
    app = FastAPI()
    app.include_router(internal.router, prefix="/internal")
    app.dependency_overrides[get_db] = lambda: users
    payload = {"user_id": str(uuid4()), "event_type": "notification.example", "variables": {"name": "<Анна>"}}
    def post(payload, headers=HEADERS, peer="127.0.0.1"):
        async def request():
            transport = httpx.ASGITransport(app=app, client=(peer, 10000))
            async with httpx.AsyncClient(transport=transport, base_url="https://auth-svc") as client:
                return await client.post(PATH, json=payload, headers=headers)

        return asyncio.run(request())

    return SimpleNamespace(post=post, users=users, templates=templates, smtp=smtp, payload=payload)


def test_notification_uses_confirmed_address_and_shared_email_layout(scenario):
    response = scenario.post(scenario.payload)

    assert response.status_code == 200
    assert response.json() == {"status": "sent"}
    assert scenario.templates.execute.await_args.args[1] == {"event_type": "notification.example"}
    message = scenario.smtp.await_args.kwargs
    assert message["recipient"] == "verified@example.org"
    assert message["kind"] == "notification"
    assert message["subject"] == "Уведомление"
    assert "Здравствуйте, <Анна>!" in message["text_body"]
    assert '<body><div style="max-width:600px;' in message["html_body"]
    assert "Здравствуйте, &lt;Анна&gt;!" in message["html_body"]


@pytest.mark.parametrize("caller,blocked_mode", [
    (None, None), ("chat-svc", None), ("db-svc", "insecure"),
])
def test_route_rejects_unverified_callers(scenario, monkeypatch, caller, blocked_mode):
    if blocked_mode:
        monkeypatch.setattr(security, "INTERNAL_AUTH_MODE", blocked_mode)
    headers = {"X-Caller-Identity": caller} if caller else {}
    response = scenario.post(scenario.payload, headers=headers)

    assert response.status_code == 403
    scenario.users.scalar.assert_not_awaited()
    scenario.smtp.assert_not_awaited()


def test_identity_header_from_outside_sidecar_is_rejected(scenario):
    response = scenario.post(scenario.payload, peer="172.18.0.2")

    assert response.status_code == 403
    scenario.users.scalar.assert_not_awaited()


@pytest.mark.parametrize("changes", [
    {"event_type": "password_reset"}, {"variables": {}}, {"variables": {"name": "Анна", "extra": "x"}},
    {"email": "other@example.org"}, {"subject": "Произвольная тема"}, {"body_html": "<h1>Произвольный HTML</h1>"},
])
def test_invalid_event_values_and_freeform_email_are_rejected(scenario, changes):
    response = scenario.post({**scenario.payload, **changes})

    assert response.status_code == 422
    scenario.smtp.assert_not_awaited()


def test_missing_recipient_is_skipped(scenario):
    scenario.users.scalar.return_value = None
    response = scenario.post(scenario.payload)

    assert response.json() == {"status": "skipped"}
    scenario.templates.execute.assert_not_awaited()
    scenario.smtp.assert_not_awaited()


def test_unknown_template_is_reported(scenario):
    scenario.templates.execute.return_value.first.return_value = None
    response = scenario.post(scenario.payload)

    assert response.status_code == 404
    scenario.smtp.assert_not_awaited()


@pytest.mark.parametrize("failure", ["template_storage", "smtp"])
def test_unavailable_template_storage_and_smtp_return_503(scenario, failure):
    if failure == "template_storage":
        scenario.templates.execute.side_effect = RuntimeError("Template storage unavailable")
    else:
        scenario.smtp.side_effect = mail.EmailDeliveryError("SMTP unavailable")
    response = scenario.post(scenario.payload)

    assert response.status_code == 503
