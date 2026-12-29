"""Regression tests for defects found in the code review. Each one failed before its fix."""
import base64
import json
import ssl
from unittest import mock

import pytest

from app import create_app
from app.extensions import db, limiter
from app.models import Certificate, Course, Enrollment, Payment, User, Workshop, WorkshopRegistration, utcnow
from config import Config, TestConfig
from conftest import PASSWORD, csrf_from, login, make_user, post


# 1 ── a deactivated account must lose access immediately (it used to keep its session) ──
def test_deactivated_student_session_is_cut_immediately(app, student):
    c = app.test_client()
    login(c, "student@example.com")
    assert c.get("/dashboard").status_code == 200
    student.is_active_account = False
    db.session.commit()
    r = c.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert post(c, "/courses/generative-ai-everyday-work/enroll", page="/contact").status_code in (302, 400)
    assert Enrollment.query.count() == 0


# 2 ── changing/resetting a password must invalidate every other session ──
def test_password_change_logs_out_other_sessions(app, student):
    a, b = app.test_client(), app.test_client()
    login(a, "student@example.com"); login(b, "student@example.com")
    assert b.get("/dashboard").status_code == 200
    new = "Brand-New-Passw0rd!"
    assert post(a, "/account/password", {"current": PASSWORD, "password": new, "confirm": new}).status_code == 302
    assert a.get("/dashboard").status_code == 200          # the device that changed it stays signed in
    r = b.get("/dashboard")                                 # a stolen/old session does not
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_admin_password_reset_logs_user_out(app, owner, student):
    s = app.test_client(); login(s, "student@example.com")
    adm = app.test_client(); login(adm, "owner@example.com", admin=True)
    from conftest import post as p
    # promote to a managed staff user so the reset route applies
    student.role = "support"; db.session.commit()
    p(adm, f"/admin/users/{student.id}/reset-password", page="/admin/users")
    assert s.get("/dashboard").status_code == 302


# 3 ── cancel + re-enrol a PAID course that was already paid must not strand the student ──
def test_reenrol_after_confirmed_payment_reactivates(app, client, student):
    slug = "web-development-fundamentals"
    login(client, "student@example.com")
    post(client, f"/courses/{slug}/enroll", page=f"/courses/{slug}")
    pay = Payment.query.one()
    pay.status = "confirmed"; Enrollment.query.one().status = "active"; db.session.commit()
    post(client, f"/courses/{slug}/cancel", page="/account")
    assert Enrollment.query.one().status == "cancelled"
    post(client, f"/courses/{slug}/enroll", page=f"/courses/{slug}")
    assert Enrollment.query.one().status == "active"        # already paid: no second payment, no limbo
    assert Payment.query.count() == 1


def test_reregister_paid_workshop_after_confirmed_payment(app, client, student):
    ws = Workshop.query.filter(Workshop.starts_at > utcnow(), Workshop.price > 0).first()
    login(client, "student@example.com")
    post(client, f"/workshops/{ws.slug}/register", page=f"/workshops/{ws.slug}")
    Payment.query.one().status = "confirmed"; WorkshopRegistration.query.one().status = "registered"; db.session.commit()
    post(client, f"/workshops/{ws.slug}/cancel", page="/account")
    post(client, f"/workshops/{ws.slug}/register", page=f"/workshops/{ws.slug}")
    assert WorkshopRegistration.query.one().status == "registered" and Payment.query.count() == 1


# 4 ── SMTP must verify certificates (smtplib's default context does not) ──
@pytest.mark.parametrize("ssl_mode", [False, True])
def test_smtp_uses_verifying_tls_context(app, ssl_mode):
    from app.mailer import send_mail
    app.config.update(MAIL_ENABLED=True, MAIL_SERVER="smtp.example.com", MAIL_FROM="a@b.co", MAIL_USE_SSL=ssl_mode,
                      MAIL_USE_TLS=not ssl_mode, MAIL_USERNAME="u", MAIL_PASSWORD="p", MAIL_PORT=465 if ssl_mode else 587)
    name = "SMTP_SSL" if ssl_mode else "SMTP"
    with mock.patch(f"smtplib.{name}") as smtp:
        send_mail("x@example.com", "s", "b", "test")
    ctx = smtp.call_args.kwargs.get("context") if ssl_mode else smtp.return_value.starttls.call_args.kwargs.get("context")
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


# 5 ── reset/verify tokens must not expose any part of the password hash ──
def test_token_does_not_leak_password_hash(app, student):
    from app.mailer import make_token
    tok = make_token("reset", student)
    payload = tok.split(".")[0]
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert student.password_hash[-10:] not in json.dumps(data)
    assert student.password_hash[-6:] not in tok


# 6 ── rebrand leftover ──
def test_certificate_code_uses_new_brand_prefix(app, client, student):
    from test_features import complete_course
    login(client, "student@example.com")
    complete_course(client, student)
    client.get("/courses/generative-ai-everyday-work/certificate")
    code = Certificate.query.one().code
    assert code.startswith("WJ-") and len(code) >= 19
    assert app.test_client().get(f"/verify/{code}").status_code == 200


# 7 ── static assets must not eat the per-IP page budget; abuse limits stay on ──
class RateOn(TestConfig):
    RATELIMIT_ENABLED = True


def test_static_files_are_not_rate_limited():
    app = create_app(RateOn)
    with app.app_context():
        db.create_all(); limiter.reset()
        c = app.test_client()
        codes = {c.get("/static/css/main.css").status_code for _ in range(80)}
        assert codes == {200}
        assert any(c.get("/about").status_code == 429 for _ in range(80))  # pages still limited
        limiter.reset(); db.session.remove(); db.drop_all()


# 8 ── e-mail bombing: a victim's mailbox is throttled per address, not only per IP ──
def test_forgot_password_throttled_per_target_email():
    app = create_app(RateOn)

    @app.before_request
    def _fresh():  # same harness reset as conftest (shared app context caches csrf/current_user on g)
        from flask import g
        g.pop("csrf_token", None); g.pop("_login_user", None)

    with app.app_context():
        db.create_all(); limiter.reset()
        make_user("victim@example.com")
        codes = []
        for i in range(6):
            c = app.test_client()  # a different "attacker" session each time
            c.environ_base["REMOTE_ADDR"] = f"10.0.0.{i + 1}"  # and a different IP
            tok = csrf_from(c.get("/forgot-password").get_data(as_text=True))
            codes.append(c.post("/forgot-password", data={"csrf_token": tok, "email": "victim@example.com"}).status_code)
        assert 429 in codes
        limiter.reset(); db.session.remove(); db.drop_all()


# 9 ── production/Vercel misconfigurations must fail loudly ──
def test_vercel_without_secret_key_refuses_even_in_dev(monkeypatch):
    class V(Config):
        ON_VERCEL = True
        SECRET_KEY = None
        IS_PRODUCTION = False
    with pytest.raises(RuntimeError):
        V.validate()


def test_production_mail_requires_public_base_url():
    class P(Config):
        IS_PRODUCTION = True
        SECRET_KEY = "x" * 32
        MAIL_ENABLED = True
        PUBLIC_BASE_URL = ""
        ON_VERCEL = False
        SQLALCHEMY_DATABASE_URI = "postgresql+psycopg://u:p@h/d"
    with pytest.raises(RuntimeError):
        P.validate()


def test_vercel_defaults_to_one_trusted_proxy(monkeypatch):
    monkeypatch.setenv("VERCEL", "1"); monkeypatch.delenv("TRUSTED_PROXY_COUNT", raising=False)
    import importlib, config
    importlib.reload(config)
    try:
        assert config.Config.TRUSTED_PROXY_COUNT == 1
    finally:
        monkeypatch.delenv("VERCEL"); importlib.reload(config)


# 10 ── backups hold personal data: never world-readable, even for an instant ──
def test_backup_files_and_dir_are_private(tmp_path):
    import sqlite3, stat
    from app.backup import backup
    db_file = tmp_path / "l.db"; sqlite3.connect(db_file).execute("create table t(x)").connection.commit()
    out = backup(f"sqlite:///{db_file}", tmp_path / "bk")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert stat.S_IMODE(out.parent.stat().st_mode) == 0o700


# 11 ── the last seat must not be sold twice (needs a real row lock → PostgreSQL only) ──
def test_concurrent_registrations_never_oversell_the_last_seat(app):
    import os, threading
    if not os.environ.get("TEST_DATABASE_URL", "").startswith("postgresql"):
        pytest.skip("row-level locking is only meaningful on PostgreSQL (set TEST_DATABASE_URL)")
    ws = Workshop.query.filter(Workshop.starts_at > utcnow(), Workshop.price == 0).first()
    ws.capacity = 1
    emails = [f"racer{i}@example.com" for i in range(8)]
    for e in emails:
        make_user(e)
    db.session.commit()
    slug, barrier, results = ws.slug, threading.Barrier(len(emails)), []

    def worker(email):
        with app.app_context():
            c = app.test_client()
            login(c, email)
            tok = csrf_from(c.get(f"/workshops/{slug}").get_data(as_text=True))
            barrier.wait()  # all post at the same instant
            results.append(c.post(f"/workshops/{slug}/register", data={"csrf_token": tok}).status_code)
            db.session.remove()

    threads = [threading.Thread(target=worker, args=(e,)) for e in emails]
    [t.start() for t in threads]; [t.join() for t in threads]
    db.session.expire_all()
    assert all(code < 500 for code in results), results
    assert WorkshopRegistration.query.filter_by(workshop_id=ws.id, status="registered").count() == 1


# 16 ── a copied .env.example must keep the safe defaults and point at a usable database ──
def test_empty_boolean_variable_means_default(monkeypatch):
    import config
    monkeypatch.setenv("REQUIRE_STAFF_2FA", "  ")
    assert config._bool("REQUIRE_STAFF_2FA", True) is True
    assert config._bool("REQUIRE_STAFF_2FA", False) is False
    monkeypatch.setenv("REQUIRE_STAFF_2FA", "0")
    assert config._bool("REQUIRE_STAFF_2FA", True) is False


def test_env_example_keeps_defaults(monkeypatch):
    from pathlib import Path

    from dotenv import dotenv_values

    import config
    values = dotenv_values(config.BASE_DIR / ".env.example")
    for name in ("DATABASE_URL", "REQUIRE_STAFF_2FA", "REQUIRE_EMAIL_VERIFICATION"):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value or "")
    monkeypatch.delenv("VERCEL", raising=False)
    assert config._bool("REQUIRE_STAFF_2FA", True) is True
    assert config._bool("REQUIRE_EMAIL_VERIFICATION", True) is True
    path = Path(config._db_url().removeprefix("sqlite:///"))
    assert path.is_absolute() and path.parent == config.BASE_DIR / "instance"
