from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable

from flask import Flask, jsonify, render_template, request
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
)
from flask_restful import Api
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.engine import Engine
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash



# Configuration

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "transport.db")

app = Flask(__name__, template_folder="templates")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DATABASE_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["JWT_SECRET_KEY"] = os.getenv(
    "JWT_SECRET_KEY",
    "transitops-change-this-secret-in-production",
)
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=12)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=7)
app.config["JWT_ERROR_MESSAGE_KEY"] = "message"

CORS(app)
api = Api(app)
db = SQLAlchemy(app)
jwt = JWTManager(app)
jwt_blocklist: set[str] = set()


@event.listens_for(Engine, "connect")
def configure_sqlite(connection: Any, _connection_record: Any) -> None:
    """Use an in-memory rollback journal to avoid local journal-file I/O errors."""
    cursor = connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=MEMORY")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()



# Models

class Role(db.Model):
    """System role used for RBAC checks."""

    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    role_name = db.Column(db.String(60), unique=True, nullable=False, index=True)
    description = db.Column(db.String(255), nullable=False)

    users = db.relationship("User", back_populates="role", lazy=True)


class User(db.Model):
    """Application user account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    phone = db.Column(db.String(10), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    last_login = db.Column(db.DateTime, nullable=True)

    role = db.relationship("Role", back_populates="users")



# Response Helpers

def success_response(
    message: str,
    data: dict[str, Any] | list[Any] | None = None,
    status_code: int = 200,
):
    """Return the standard successful JSON response."""
    return jsonify(
        {
            "success": True,
            "message": message,
            "data": data if data is not None else {},
        }
    ), status_code


def error_response(
    message: str,
    errors: dict[str, Any] | None = None,
    status_code: int = 400,
):
    """Return the standard error JSON response."""
    return jsonify(
        {
            "success": False,
            "message": message,
            "errors": errors if errors is not None else {},
        }
    ), status_code


def serialize_role(role: Role) -> dict[str, Any]:
    """Convert a role model to a safe API object."""
    return {
        "id": role.id,
        "role_name": role.role_name,
        "description": role.description,
    }


def serialize_user(user: User) -> dict[str, Any]:
    """Convert a user model to a safe API object."""
    return {
        "id": user.id,
        "name": user.full_name,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "role": user.role.role_name,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "updated_at": user.updated_at.isoformat() if user.updated_at else None,
        "last_login": user.last_login.isoformat() if user.last_login else None,
    }


# Validation


EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_PATTERN = re.compile(r"^\d{10}$")
PASSWORD_RULES = {
    "min_length": re.compile(r"^.{8,}$"),
    "uppercase": re.compile(r"[A-Z]"),
    "lowercase": re.compile(r"[a-z]"),
    "number": re.compile(r"\d"),
    "special": re.compile(r"[^A-Za-z0-9]"),
}


def get_request_data() -> dict[str, Any]:
    """Read JSON payloads while tolerating form posts for frontend flexibility."""
    if request.is_json:
        payload = request.get_json(silent=True)
        return payload if isinstance(payload, dict) else {}
    return request.form.to_dict()


def normalize_string(value: Any) -> str:
    """Normalize incoming scalar values for validation."""
    return str(value).strip() if value is not None else ""


def validate_registration_payload(data: dict[str, Any]) -> dict[str, str]:
    """Validate the register API contract."""
    errors: dict[str, str] = {}

    name = normalize_string(data.get("name"))
    email = normalize_string(data.get("email")).lower()
    phone = normalize_string(data.get("phone"))
    password = normalize_string(data.get("password"))
    role = normalize_string(data.get("role"))

    if not name:
        errors["name"] = "Name is required."
    elif len(name) < 3:
        errors["name"] = "Name must be at least 3 characters."
    elif len(name) > 80:
        errors["name"] = "Name must not exceed 80 characters."

    if not email:
        errors["email"] = "Email is required."
    elif not EMAIL_PATTERN.fullmatch(email):
        errors["email"] = "Email format is invalid."

    if not phone:
        errors["phone"] = "Phone is required."
    elif not PHONE_PATTERN.fullmatch(phone):
        errors["phone"] = "Phone must contain exactly 10 digits."

    if not password:
        errors["password"] = "Password is required."
    else:
        missing_rules = [
            rule_name
            for rule_name, pattern in PASSWORD_RULES.items()
            if not pattern.search(password)
        ]
        if missing_rules:
            errors["password"] = (
                "Password must be at least 8 characters and include uppercase, "
                "lowercase, number, and special character."
            )

    if not role:
        errors["role"] = "Role is required."

    return errors


def validate_login_payload(data: dict[str, Any]) -> dict[str, str]:
    """Validate the login API contract."""
    errors: dict[str, str] = {}
    email = normalize_string(data.get("email")).lower()
    password = normalize_string(data.get("password"))

    if not email:
        errors["email"] = "Email is required."
    elif not EMAIL_PATTERN.fullmatch(email):
        errors["email"] = "Email format is invalid."

    if not password:
        errors["password"] = "Password is required."

    return errors



# JWT and RBAC

def make_token_claims(user: User) -> dict[str, Any]:
    """Build custom JWT claims required by TransitOps."""
    return {
        "user_id": user.id,
        "email": user.email,
        "role": user.role.role_name,
    }


def role_required(*allowed_roles: str) -> Callable:
    """Restrict a protected endpoint to one or more roles."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        @jwt_required()
        def wrapper(*args: Any, **kwargs: Any):
            claims = get_jwt()
            user_role = claims.get("role")

            if user_role not in allowed_roles:
                return error_response(
                    "Forbidden: insufficient role permissions.",
                    {"role": "You are not allowed to access this resource."},
                    403,
                )

            return func(*args, **kwargs)

        return wrapper

    return decorator


@jwt.token_in_blocklist_loader
def is_token_revoked(_jwt_header: dict[str, Any], jwt_payload: dict[str, Any]) -> bool:
    """Check whether a token has been revoked through logout."""
    return jwt_payload.get("jti") in jwt_blocklist


@jwt.expired_token_loader
def expired_token_callback(_jwt_header: dict[str, Any], _jwt_payload: dict[str, Any]):
    return error_response("Token has expired.", {"token": "expired"}, 401)


@jwt.invalid_token_loader
def invalid_token_callback(reason: str):
    return error_response("Invalid token.", {"token": reason}, 401)


@jwt.unauthorized_loader
def missing_token_callback(reason: str):
    return error_response("Authorization token is required.", {"token": reason}, 401)


@jwt.revoked_token_loader
def revoked_token_callback(_jwt_header: dict[str, Any], _jwt_payload: dict[str, Any]):
    return error_response("Token has been revoked.", {"token": "revoked"}, 401)



# Routes

@app.get("/")
def home():
    """Render the authentication frontend."""
    return render_template("auth.html")


@app.get("/api/roles")
def get_roles():
    """Return all available roles for the registration form."""
    roles = Role.query.order_by(Role.role_name.asc()).all()
    return success_response(
        "Roles retrieved successfully.",
        {"roles": [serialize_role(role) for role in roles]},
    )


@app.post("/api/register")
def register():
    """Register a new TransitOps user."""
    data = get_request_data()
    validation_errors = validate_registration_payload(data)

    if validation_errors:
        return error_response("Validation failed.", validation_errors, 400)

    name = normalize_string(data.get("name"))
    email = normalize_string(data.get("email")).lower()
    phone = normalize_string(data.get("phone"))
    password = normalize_string(data.get("password"))
    role_name = normalize_string(data.get("role"))

    if User.query.filter_by(email=email).first():
        return error_response(
            "Email already exists.",
            {"email": "An account with this email already exists."},
            409,
        )

    role = Role.query.filter_by(role_name=role_name).first()
    if role is None:
        return error_response(
            "Invalid role.",
            {"role": "Selected role does not exist."},
            400,
        )

    user = User(
        full_name=name,
        email=email,
        phone=phone,
        password_hash=generate_password_hash(password),
        role_id=role.id,
        is_active=True,
    )

    try:
        db.session.add(user)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return error_response(
            "Email already exists.",
            {"email": "An account with this email already exists."},
            409,
        )

    return success_response(
        "Registration successful.",
        {"user": serialize_user(user)},
        201,
    )


@app.post("/api/login")
def login():
    """Authenticate a user and issue JWT access and refresh tokens."""
    data = get_request_data()
    validation_errors = validate_login_payload(data)

    if validation_errors:
        return error_response("Validation failed.", validation_errors, 400)

    email = normalize_string(data.get("email")).lower()
    password = normalize_string(data.get("password"))
    user = User.query.filter_by(email=email).first()

    if user is None or not check_password_hash(user.password_hash, password):
        return error_response(
            "Invalid email or password.",
            {"credentials": "The provided credentials are incorrect."},
            401,
        )

    if not user.is_active:
        return error_response(
            "User account is inactive.",
            {"account": "This account is suspended or inactive."},
            403,
        )

    user.last_login = datetime.now(timezone.utc)
    db.session.commit()

    claims = make_token_claims(user)
    access_token = create_access_token(
        identity=str(user.id),
        additional_claims=claims,
    )
    refresh_token = create_refresh_token(
        identity=str(user.id),
        additional_claims=claims,
    )

    return success_response(
        "Login successful.",
        {
            "user": serialize_user(user),
            "role": user.role.role_name,
            "access_token": access_token,
            "refresh_token": refresh_token,
        },
    )


@app.post("/api/logout")
@jwt_required()
def logout():
    """Revoke the currently supplied JWT."""
    jwt_payload = get_jwt()
    jwt_blocklist.add(jwt_payload["jti"])
    return success_response("Logout successful.")


@app.post("/api/refresh")
@jwt_required(refresh=True)
def refresh():
    """Generate a fresh access token from a valid refresh token."""
    user_id = get_jwt_identity()
    user = db.session.get(User, int(user_id)) if user_id else None

    if user is None:
        return error_response("User not found.", {"user": "User no longer exists."}, 404)

    if not user.is_active:
        return error_response(
            "User account is inactive.",
            {"account": "This account is suspended or inactive."},
            403,
        )

    access_token = create_access_token(
        identity=str(user.id),
        additional_claims=make_token_claims(user),
    )
    return success_response(
        "Access token refreshed successfully.",
        {"access_token": access_token},
    )


@app.get("/api/me")
@jwt_required()
def me():
    """Return the authenticated user's current profile."""
    user_id = get_jwt_identity()
    user = db.session.get(User, int(user_id)) if user_id else None

    if user is None:
        return error_response("User not found.", {"user": "User no longer exists."}, 404)

    if not user.is_active:
        return error_response(
            "User account is inactive.",
            {"account": "This account is suspended or inactive."},
            403,
        )

    return success_response("Current user retrieved successfully.", {"user": serialize_user(user)})



# Error Handlers

@app.errorhandler(HTTPException)
def handle_http_exception(error: HTTPException):
    """Return framework HTTP errors in the standard JSON shape."""
    return error_response(
        error.description or "Request failed.",
        {"http": error.name},
        error.code or 500,
    )


@app.errorhandler(SQLAlchemyError)
def handle_database_exception(_error: SQLAlchemyError):
    """Hide database internals from API clients."""
    db.session.rollback()
    return error_response(
        "A database error occurred.",
        {"database": "Unable to complete the request."},
        500,
    )


@app.errorhandler(Exception)
def handle_unexpected_exception(_error: Exception):
    """Return a safe message for unexpected failures."""
    db.session.rollback()
    return error_response(
        "An unexpected error occurred.",
        {"server": "Please try again later."},
        500,
    )



# Database Initialization

def seed_roles() -> None:
    """Seed required RBAC roles if they are missing."""
    default_roles = [
        ("Fleet Manager", "Manages fleet assets, trips, and operations."),
        ("Driver", "Executes trips and updates assigned transport activity."),
        ("Safety Officer", "Reviews compliance, safety, and incident records."),
        ("Financial Analyst", "Reviews fuel, maintenance, expense, and cost reports."),
    ]

    for role_name, description in default_roles:
        existing_role = Role.query.filter_by(role_name=role_name).first()
        if existing_role is None:
            db.session.add(Role(role_name=role_name, description=description))

    db.session.commit()


def initialize_database() -> None:
    """Create the SQLite database and required seed data."""
    with app.app_context():
        db.create_all()
        seed_roles()


initialize_database()


# Main

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
