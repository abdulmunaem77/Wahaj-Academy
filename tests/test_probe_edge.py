"""Adversarial / edge-case probes. Anything that answers 5xx or leaks is a bug."""
import pytest
from app.extensions import db
from app.models import User, Workshop
from conftest import login, post

BIG = 10 ** 30


def no_5xx(r):
    assert r.status_code < 500, r.status_code


@pytest.mark.parametrize("url", [f"/admin/e/courses/{BIG}/edit", f"/admin/students/{BIG}", f"/admin/workshops/{BIG}/registrations",
                                 f"/admin/courses/{BIG}/lessons", f"/payments/{BIG}", f"/admin/lessons/{BIG}/edit"])
def test_huge_ids_are_404_not_500(app, owner, url):
    c = app.test_client(); login(c, "owner@example.com", admin=True)
    r = c.get(url); no_5xx(r)
    assert r.status_code in (404, 403)


def test_huge_ids_on_post_routes(app, owner, student):
    c = app.test_client(); login(c, "owner@example.com", admin=True)
    for u in (f"/admin/payments/{BIG}/confirm", f"/admin/bookings/{BIG}/status", f"/admin/users/{BIG}/toggle",
              f"/admin/reviews/{BIG}/delete", f"/notifications/{BIG}/open", f"/consultations/booking/{BIG}/cancel"):
        no_5xx(post(c, u, {"status": "confirmed"}, page="/admin/users"))


@pytest.mark.parametrize("when", ["0001-01-01T00:00", "9999-12-31T23:59", "0000-00-00T00:00", "1970-01-01T00:00", "2026-02-30T10:00"])
def test_absurd_booking_dates_do_not_crash(client, student, when):
    login(client, "student@example.com")
    r = post(client, "/consultations/ai-adoption-strategy-session/book", {"when": when, "notes": ""},
             page="/consultations/ai-adoption-strategy-session/book")
    no_5xx(r)


@pytest.mark.parametrize("when", ["0001-01-01T00:00", "9999-12-31T23:59"])
def test_absurd_workshop_dates_in_admin_do_not_crash(app, owner, when):
    c = app.test_client(); login(c, "owner@example.com", admin=True)
    data = {"slug": "", "instructor_id": 1, "title_ar": "ت", "title_en": "T", "summary_ar": "s", "summary_en": "s", "description_ar": "d",
            "description_en": "d", "starts_at": when, "duration_minutes": "60", "capacity": "5", "price": "0"}
    no_5xx(post(c, "/admin/e/workshops/new", data, page="/admin/e/workshops/new"))
    assert Workshop.query.filter_by(title_en="T").count() == 0


def test_extra_fields_are_not_mass_assigned(app, student):
    c = app.test_client(); login(c, "student@example.com")
    post(c, "/account", {"name": "New Name", "locale": "en", "role": "owner", "is_active_account": "", "email": "evil@example.com",
                         "must_change_password": "1", "email_verified": "1", "totp_enabled": "1"})
    u = db.session.get(User, student.id)
    assert (u.role, u.email, u.is_active_account, u.totp_enabled) == ("student", "student@example.com", True, False) and u.name == "New Name"


@pytest.mark.parametrize("method", ["put", "delete", "patch"])
def test_verb_tampering(client, method):
    for url in ("/", "/login", "/courses/", "/admin/login", "/logout", "/account"):
        assert getattr(client, method)(url).status_code in (405, 302, 400), (method, url)


def test_static_path_traversal(client):
    for p in ("/static/../config.py", "/static/..%2fconfig.py", "/static/%2e%2e/config.py", "/static//etc/passwd"):
        r = client.get(p, follow_redirects=True)  # '//' is normalised with a 308, then must still 404
        assert r.status_code in (404, 400) and b"class Config" not in r.data and b"root:" not in r.data


def test_tampered_session_cookie_is_anonymous(app, student):
    c = app.test_client(); login(c, "student@example.com")
    cookie = c.get_cookie("session")
    c.set_cookie("session", cookie.value[:-3] + ("AAA" if not cookie.value.endswith("AAA") else "BBB"))
    assert c.get("/dashboard").status_code == 302


def test_old_style_integer_session_id_is_rejected(app, student):
    c = app.test_client()
    with c.session_transaction() as s:
        s["_user_id"] = str(student.id)  # what pre-fix cookies looked like
        s["_fresh"] = True
    assert c.get("/dashboard").status_code == 302


def test_search_and_filters_survive_garbage(client):
    for q in ("\x00", "%00", "a" * 5000, "😀" * 200, "' UNION SELECT password_hash FROM users--"):
        no_5xx(client.get("/courses/", query_string={"q": q, "category": q, "level": q, "price": q, "sort": q, "page": q}))
    assert "scrypt" not in client.get("/courses/", query_string={"q": "' UNION SELECT password_hash FROM users--"}).get_data(as_text=True)


def test_unicode_and_null_in_forms(client):
    r = post(client, "/contact", {"name": "Zoë \x00 Ali", "email": "z@example.com", "topic": "general", "message": "مرحبا\x00 hello there"}, page="/contact")
    assert r.status_code == 400  # NUL is refused outright (PostgreSQL could not store it)
    ok = post(client, "/contact", {"name": "Zoë Ali", "email": "z@example.com", "topic": "general", "message": "مرحبا hello there 😀"}, page="/contact")
    assert ok.status_code == 302  # real unicode/emoji is fine


def test_login_with_non_string_like_inputs(client):
    for email in ("", " ", "a" * 400, "\x00", "{{7*7}}", "${7*7}"):
        no_5xx(post(client, "/login", {"email": email, "password": "x"}, page="/login"))


@pytest.mark.parametrize("page", ["99999999999999999999999", "9223372036854775807", "-99999999999999999999", "0", "abc", "1.5"])
def test_absurd_page_numbers(app, owner, page):
    no_5xx(app.test_client().get("/courses/", query_string={"page": page}))
    c = app.test_client(); login(c, "owner@example.com", admin=True)
    for u in ("/admin/e/courses/", "/admin/students", "/admin/audit", "/admin/payments", "/admin/messages"):
        no_5xx(c.get(u, query_string={"page": page}))
