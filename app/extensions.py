import sqlite3

from flask import request
from sqlalchemy import event
from sqlalchemy.engine import Engine
from flask_limiter import Limiter
from flask_login import LoginManager
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect


def client_ip():
    # Behind a trusted proxy ProxyFix has already rewritten remote_addr.
    return request.remote_addr or "unknown"


@event.listens_for(Engine, "connect")
def _sqlite_enforce_foreign_keys(dbapi_connection, _record):
    """SQLite ignores FOREIGN KEY constraints unless asked; PostgreSQL always enforces them.
    Enforcing here keeps development/test behaviour identical to production."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


def email_key():
    """Rate-limit key: the e-mail address being targeted (stops mailbox flooding from many IPs)."""
    return "email:" + (request.form.get("email") or "").strip().lower()[:254]


db = SQLAlchemy()
migrate = Migrate()
csrf = CSRFProtect()
login_manager = LoginManager()
limiter = Limiter(key_func=client_ip, default_limits=["600 per hour", "60 per minute"])
