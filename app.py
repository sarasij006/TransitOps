from __future__ import annotations

import os
import re
from datetime import date, datetime, timedelta, timezone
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
from sqlalchemy import event, text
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


@app.get("/dashboard")
def dashboard_page():
    """Render the dashboard frontend."""
    return render_template("dashboard.html")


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


# #########################################################
# Fleet Reference Models
# #########################################################

class Vehicle(db.Model):
    """Minimal fleet vehicle reference used by fuel and expense records."""

    __tablename__ = "vehicles"

    id = db.Column(db.Integer, primary_key=True)
    vehicle_number = db.Column(db.String(40), unique=True, nullable=False, index=True)
    type = db.Column(db.String(40), nullable=False, default="Truck")
    region = db.Column(db.String(80), nullable=False, default="East")
    status = db.Column(db.String(30), nullable=False, default="Active")
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    fuel_logs = db.relationship("FuelLog", back_populates="vehicle", lazy=True)
    expenses = db.relationship("Expense", back_populates="vehicle", lazy=True)
    trips = db.relationship("Trip", back_populates="vehicle", lazy=True)


class Trip(db.Model):
    """Minimal trip reference for assigning driver fuel entries."""

    __tablename__ = "trips"

    id = db.Column(db.Integer, primary_key=True)
    trip_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False)
    assigned_driver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    source = db.Column(db.String(120), nullable=False, default="Depot")
    destination = db.Column(db.String(120), nullable=False, default="Destination")
    planned_distance = db.Column(db.Float, nullable=False, default=0)
    cargo_weight = db.Column(db.Float, nullable=False, default=0)
    status = db.Column(db.String(30), nullable=False, default="Draft")
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    vehicle = db.relationship("Vehicle", back_populates="trips")
    assigned_driver = db.relationship("User", foreign_keys=[assigned_driver_id])
    fuel_logs = db.relationship("FuelLog", back_populates="trip", lazy=True)


# #########################################################
# FuelLog Model
# #########################################################

class FuelLog(db.Model):
    """Fuel consumption log for one vehicle and optional trip."""

    __tablename__ = "fuel_logs"

    id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False)
    trip_id = db.Column(db.Integer, db.ForeignKey("trips.id"), nullable=True)
    fuel_station = db.Column(db.String(120), nullable=False)
    fuel_date = db.Column(db.Date, nullable=False)
    liters = db.Column(db.Float, nullable=False)
    cost = db.Column(db.Float, nullable=False)
    odometer = db.Column(db.Integer, nullable=False)
    remarks = db.Column(db.String(255), nullable=True)
    recorded_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    vehicle = db.relationship("Vehicle", back_populates="fuel_logs")
    trip = db.relationship("Trip", back_populates="fuel_logs")
    recorder = db.relationship("User", foreign_keys=[recorded_by])


# #########################################################
# Expense Model
# #########################################################

class Expense(db.Model):
    """Vehicle operating expense record."""

    __tablename__ = "expenses"

    id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False)
    expense_type = db.Column(db.String(30), nullable=False)
    description = db.Column(db.String(255), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    expense_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="Pending")
    receipt = db.Column(db.String(255), nullable=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    vehicle = db.relationship("Vehicle", back_populates="expenses")
    creator = db.relationship("User", foreign_keys=[created_by])


# #########################################################
# Maintenance Model
# #########################################################

class Maintenance(db.Model):
    """Vehicle maintenance work order."""

    __tablename__ = "maintenance"

    id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False)
    issue = db.Column(db.String(120), nullable=False)
    description = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Pending")
    cost = db.Column(db.Float, nullable=False, default=0)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    created_at = db.Column(
        db.DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    vehicle = db.relationship("Vehicle", foreign_keys=[vehicle_id])


# #########################################################
# Fuel Utility Functions
# #########################################################

VALID_VEHICLE_STATUSES = {"Active", "Available", "On Trip"}
BLOCKED_VEHICLE_STATUSES = {"Retired", "In Shop"}
VALID_EXPENSE_TYPES = {"Fuel", "Maintenance", "Toll", "Parking", "Insurance", "Repair", "Other"}
VALID_EXPENSE_STATUSES = {"Pending", "Approved", "Rejected"}
VALID_TRIP_STATUSES = {"Draft", "Dispatched", "Completed", "Cancelled"}
VALID_MAINTENANCE_STATUSES = {"Pending", "In Progress", "Completed", "Cancelled"}


def parse_iso_date(value: Any, field_name: str, errors: dict[str, str]) -> date | None:
    """Parse a YYYY-MM-DD date from request data."""
    raw_value = normalize_string(value)
    if not raw_value:
        errors[field_name] = "Date is required."
        return None

    try:
        return date.fromisoformat(raw_value)
    except ValueError:
        errors[field_name] = "Date must use YYYY-MM-DD format."
        return None


def parse_positive_float(value: Any, field_name: str, errors: dict[str, str]) -> float | None:
    """Parse and validate a positive decimal number."""
    try:
        parsed_value = float(value)
    except (TypeError, ValueError):
        errors[field_name] = f"{field_name.replace('_', ' ').title()} must be a number."
        return None

    if parsed_value <= 0:
        errors[field_name] = f"{field_name.replace('_', ' ').title()} must be greater than 0."
        return None

    return parsed_value


def parse_positive_int(value: Any, field_name: str, errors: dict[str, str]) -> int | None:
    """Parse and validate a positive integer."""
    try:
        parsed_value = int(value)
    except (TypeError, ValueError):
        errors[field_name] = f"{field_name.replace('_', ' ').title()} must be a number."
        return None

    if parsed_value <= 0:
        errors[field_name] = f"{field_name.replace('_', ' ').title()} must be greater than 0."
        return None

    return parsed_value


def current_user_from_jwt() -> User | None:
    """Load the authenticated user for protected fleet APIs."""
    identity = get_jwt_identity()
    return db.session.get(User, int(identity)) if identity else None


def current_role() -> str:
    """Return the role claim from the current access token."""
    return normalize_string(get_jwt().get("role"))


def find_vehicle(vehicle_id: Any, errors: dict[str, str]) -> Vehicle | None:
    """Validate that a vehicle exists and is available for operating records."""
    vehicle = db.session.get(Vehicle, vehicle_id) if vehicle_id else None
    if vehicle is None:
        errors["vehicle_id"] = "Vehicle must exist."
        return None

    if vehicle.status in BLOCKED_VEHICLE_STATUSES:
        errors["vehicle_id"] = f"Vehicle cannot be {vehicle.status}."
        return None

    return vehicle


def validate_odometer(vehicle_id: int, odometer: int, fuel_log_id: int | None = None) -> dict[str, str]:
    """Ensure odometer values always increase for the vehicle."""
    query = FuelLog.query.filter_by(vehicle_id=vehicle_id)
    if fuel_log_id is not None:
        query = query.filter(FuelLog.id != fuel_log_id)

    latest_log = query.order_by(FuelLog.odometer.desc()).first()
    if latest_log and odometer <= latest_log.odometer:
        return {
            "odometer": (
                "Odometer must be greater than the previous fuel log "
                f"({latest_log.odometer})."
            )
        }

    return {}


def previous_fuel_log(fuel_log: FuelLog) -> FuelLog | None:
    """Return the previous fuel log by odometer for fuel efficiency."""
    return (
        FuelLog.query.filter(
            FuelLog.vehicle_id == fuel_log.vehicle_id,
            FuelLog.odometer < fuel_log.odometer,
        )
        .order_by(FuelLog.odometer.desc())
        .first()
    )


def fuel_log_efficiency(fuel_log: FuelLog) -> float | None:
    """Calculate efficiency as distance travelled divided by fuel consumed."""
    previous_log = previous_fuel_log(fuel_log)
    if previous_log is None or fuel_log.liters <= 0:
        return None

    distance = fuel_log.odometer - previous_log.odometer
    if distance <= 0:
        return None

    return round(distance / fuel_log.liters, 2)


def serialize_fuel_log(fuel_log: FuelLog) -> dict[str, Any]:
    """Convert a fuel log to API JSON."""
    return {
        "id": fuel_log.id,
        "vehicle_id": fuel_log.vehicle_id,
        "vehicle": fuel_log.vehicle.vehicle_number,
        "trip_id": fuel_log.trip_id,
        "trip": fuel_log.trip.trip_code if fuel_log.trip else None,
        "fuel_station": fuel_log.fuel_station,
        "fuel_date": fuel_log.fuel_date.isoformat(),
        "liters": fuel_log.liters,
        "cost": fuel_log.cost,
        "odometer": fuel_log.odometer,
        "remarks": fuel_log.remarks,
        "recorded_by": fuel_log.recorded_by,
        "recorded_by_name": fuel_log.recorder.full_name if fuel_log.recorder else None,
        "fuel_efficiency": fuel_log_efficiency(fuel_log),
        "created_at": fuel_log.created_at.isoformat() if fuel_log.created_at else None,
    }


def validate_fuel_payload(data: dict[str, Any], user: User, fuel_log_id: int | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate a fuel log request payload."""
    errors: dict[str, str] = {}
    vehicle_id = parse_positive_int(data.get("vehicle_id"), "vehicle_id", errors)
    trip_id = data.get("trip_id")
    parsed_trip_id = None
    vehicle = find_vehicle(vehicle_id, errors) if vehicle_id else None
    fuel_date = parse_iso_date(data.get("fuel_date"), "fuel_date", errors)
    liters = parse_positive_float(data.get("liters"), "liters", errors)
    cost = parse_positive_float(data.get("cost"), "cost", errors)
    odometer = parse_positive_int(data.get("odometer"), "odometer", errors)
    fuel_station = normalize_string(data.get("fuel_station"))

    if not fuel_station:
        errors["fuel_station"] = "Fuel station is required."

    trip = None
    if trip_id not in (None, ""):
        parsed_trip_id = parse_positive_int(trip_id, "trip_id", errors)
        trip = db.session.get(Trip, parsed_trip_id) if parsed_trip_id else None
        if trip is None:
            errors["trip_id"] = "Trip must exist."
        elif vehicle and trip.vehicle_id != vehicle.id:
            errors["trip_id"] = "Trip does not belong to selected vehicle."

    if current_role() == "Driver":
        if trip is None:
            errors["trip_id"] = "Drivers can only add fuel logs for assigned trips."
        elif trip.assigned_driver_id != user.id:
            errors["trip_id"] = "Driver is not assigned to this trip."

    if vehicle_id and odometer:
        errors.update(validate_odometer(vehicle_id, odometer, fuel_log_id))

    payload = {
        "vehicle_id": vehicle_id,
        "trip_id": parsed_trip_id,
        "fuel_station": fuel_station,
        "fuel_date": fuel_date,
        "liters": liters,
        "cost": cost,
        "odometer": odometer,
        "remarks": normalize_string(data.get("remarks")),
    }
    return payload, errors


def fuel_query_for_role(user: User) -> Any:
    """Apply read scoping for fuel logs."""
    query = FuelLog.query
    if current_role() == "Driver":
        query = query.join(Trip, FuelLog.trip_id == Trip.id).filter(Trip.assigned_driver_id == user.id)
    return query


# #########################################################
# Expense Utility Functions
# #########################################################

def serialize_expense(expense: Expense) -> dict[str, Any]:
    """Convert an expense to API JSON."""
    return {
        "id": expense.id,
        "vehicle_id": expense.vehicle_id,
        "vehicle": expense.vehicle.vehicle_number,
        "expense_type": expense.expense_type,
        "description": expense.description,
        "amount": expense.amount,
        "expense_date": expense.expense_date.isoformat(),
        "status": expense.status,
        "receipt": expense.receipt,
        "created_by": expense.created_by,
        "created_by_name": expense.creator.full_name if expense.creator else None,
        "created_at": expense.created_at.isoformat() if expense.created_at else None,
    }


def validate_expense_payload(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate an expense request payload."""
    errors: dict[str, str] = {}
    vehicle_id = parse_positive_int(data.get("vehicle_id"), "vehicle_id", errors)
    find_vehicle(vehicle_id, errors) if vehicle_id else None
    amount = parse_positive_float(data.get("amount"), "amount", errors)
    expense_date = parse_iso_date(data.get("expense_date"), "expense_date", errors)
    expense_type = normalize_string(data.get("expense_type"))
    status = normalize_string(data.get("status")) or "Pending"
    description = normalize_string(data.get("description"))

    if expense_type not in VALID_EXPENSE_TYPES:
        errors["expense_type"] = "Expense type must be Fuel, Maintenance, Toll, Parking, Insurance, Repair, or Other."

    if status not in VALID_EXPENSE_STATUSES:
        errors["status"] = "Status must be Pending, Approved, or Rejected."

    if not description:
        errors["description"] = "Description is required."

    payload = {
        "vehicle_id": vehicle_id,
        "expense_type": expense_type,
        "description": description,
        "amount": amount,
        "expense_date": expense_date,
        "status": status,
        "receipt": normalize_string(data.get("receipt")) or None,
    }
    return payload, errors


def vehicle_cost_summary(vehicle_id: int | None = None) -> dict[str, Any]:
    """Calculate fuel, maintenance, operational, efficiency and other costs."""
    fuel_query = FuelLog.query
    expense_query = Expense.query.filter(Expense.status != "Rejected")

    if vehicle_id is not None:
        fuel_query = fuel_query.filter_by(vehicle_id=vehicle_id)
        expense_query = expense_query.filter_by(vehicle_id=vehicle_id)

    fuel_logs = fuel_query.order_by(FuelLog.vehicle_id.asc(), FuelLog.odometer.asc()).all()
    expenses = expense_query.all()

    fuel_cost = round(sum(log.cost for log in fuel_logs), 2)
    maintenance_cost = round(
        sum(expense.amount for expense in expenses if expense.expense_type == "Maintenance"),
        2,
    )
    other_expenses = round(
        sum(expense.amount for expense in expenses if expense.expense_type != "Maintenance"),
        2,
    )
    operational_cost = round(fuel_cost + maintenance_cost, 2)

    efficiencies = [
        fuel_log_efficiency(log)
        for log in fuel_logs
        if fuel_log_efficiency(log) is not None
    ]
    fuel_efficiency = round(sum(efficiencies) / len(efficiencies), 2) if efficiencies else 0

    return {
        "fuel_cost": fuel_cost,
        "maintenance_cost": maintenance_cost,
        "operational_cost": operational_cost,
        "fuel_efficiency": fuel_efficiency,
        "other_expenses": other_expenses,
    }


def can_create_expense() -> bool:
    """Return whether the current role can create expenses."""
    return current_role() in {"Fleet Manager", "Financial Analyst"}


def can_manage_records() -> bool:
    """Return whether the current role has full CRUD permission."""
    return current_role() == "Fleet Manager"


def serialize_vehicle(vehicle: Vehicle) -> dict[str, Any]:
    """Convert a vehicle model to API JSON."""
    return {
        "id": vehicle.id,
        "vehicle_number": vehicle.vehicle_number,
        "type": vehicle.type,
        "region": vehicle.region,
        "status": vehicle.status,
        "created_at": vehicle.created_at.isoformat() if vehicle.created_at else None,
    }


def serialize_trip(trip: Trip) -> dict[str, Any]:
    """Convert a trip model to API JSON."""
    return {
        "id": trip.id,
        "trip_code": trip.trip_code,
        "vehicle_id": trip.vehicle_id,
        "vehicle": trip.vehicle.vehicle_number if trip.vehicle else None,
        "assigned_driver_id": trip.assigned_driver_id,
        "assigned_driver": trip.assigned_driver.full_name if trip.assigned_driver else None,
        "source": trip.source,
        "destination": trip.destination,
        "planned_distance": trip.planned_distance,
        "cargo_weight": trip.cargo_weight,
        "status": trip.status,
        "created_at": trip.created_at.isoformat() if trip.created_at else None,
    }


def serialize_maintenance(record: Maintenance) -> dict[str, Any]:
    """Convert a maintenance record to API JSON."""
    return {
        "id": record.id,
        "vehicle_id": record.vehicle_id,
        "vehicle": record.vehicle.vehicle_number if record.vehicle else None,
        "issue": record.issue,
        "description": record.description,
        "status": record.status,
        "cost": record.cost,
        "start_date": record.start_date.isoformat(),
        "end_date": record.end_date.isoformat() if record.end_date else None,
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


def driver_user(driver_id: Any, errors: dict[str, str]) -> User | None:
    """Validate assigned driver exists and has Driver role."""
    parsed_driver_id = parse_positive_int(driver_id, "assigned_driver_id", errors)
    if not parsed_driver_id:
        return None

    driver = db.session.get(User, parsed_driver_id)
    if driver is None:
        errors["assigned_driver_id"] = "Assigned driver must exist."
        return None

    if driver.role.role_name != "Driver":
        errors["assigned_driver_id"] = "Assigned user must have Driver role."
        return None

    return driver


def validate_trip_payload(data: dict[str, Any], trip_id: int | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate trip create/update payload."""
    errors: dict[str, str] = {}
    vehicle_id = parse_positive_int(data.get("vehicle_id"), "vehicle_id", errors)
    vehicle = db.session.get(Vehicle, vehicle_id) if vehicle_id else None
    trip_code = normalize_string(data.get("trip_code"))
    assigned_driver_id = data.get("assigned_driver_id")
    source = normalize_string(data.get("source"))
    destination = normalize_string(data.get("destination"))
    planned_distance = parse_positive_float(data.get("planned_distance"), "planned_distance", errors)
    cargo_weight = parse_positive_float(data.get("cargo_weight"), "cargo_weight", errors)
    status = normalize_string(data.get("status")) or "Draft"

    if not trip_code:
        errors["trip_code"] = "Trip code is required."
    else:
        existing = Trip.query.filter_by(trip_code=trip_code).first()
        if existing and existing.id != trip_id:
            errors["trip_code"] = "Trip code already exists."

    existing_trip = db.session.get(Trip, trip_id) if trip_id else None

    if vehicle is None:
        errors["vehicle_id"] = "Vehicle must exist."
    elif (
        status == "Dispatched"
        and vehicle.status != "Available"
        and not (
            existing_trip
            and existing_trip.vehicle_id == vehicle.id
            and existing_trip.status == "Dispatched"
            and vehicle.status == "On Trip"
        )
    ):
        errors["vehicle_id"] = "Vehicle must be Available before dispatching."

    driver = driver_user(assigned_driver_id, errors) if assigned_driver_id not in (None, "") else None
    if status == "Dispatched" and driver is None:
        errors["assigned_driver_id"] = "A valid Driver is required before dispatching."

    if status not in VALID_TRIP_STATUSES:
        errors["status"] = "Status must be Draft, Dispatched, Completed, or Cancelled."

    if not source:
        errors["source"] = "Source is required."

    if not destination:
        errors["destination"] = "Destination is required."

    return {
        "trip_code": trip_code,
        "vehicle_id": vehicle_id,
        "assigned_driver_id": driver.id if driver else None,
        "source": source,
        "destination": destination,
        "planned_distance": planned_distance,
        "cargo_weight": cargo_weight,
        "status": status,
    }, errors


def apply_trip_vehicle_status(trip: Trip) -> None:
    """Synchronize vehicle status with trip lifecycle."""
    if trip.status == "Dispatched":
        trip.vehicle.status = "On Trip"
    elif trip.status in {"Completed", "Cancelled"} and trip.vehicle.status == "On Trip":
        trip.vehicle.status = "Available"


def validate_maintenance_payload(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate maintenance create/update payload."""
    errors: dict[str, str] = {}
    vehicle_id = parse_positive_int(data.get("vehicle_id"), "vehicle_id", errors)
    vehicle = db.session.get(Vehicle, vehicle_id) if vehicle_id else None
    issue = normalize_string(data.get("issue"))
    description = normalize_string(data.get("description"))
    status = normalize_string(data.get("status")) or "Pending"
    cost = parse_positive_float(data.get("cost"), "cost", errors)
    start_date = parse_iso_date(data.get("start_date"), "start_date", errors)
    end_date = parse_iso_date(data.get("end_date"), "end_date", errors) if data.get("end_date") else None

    if vehicle is None:
        errors["vehicle_id"] = "Vehicle must exist."

    if not issue:
        errors["issue"] = "Issue is required."

    if not description:
        errors["description"] = "Description is required."

    if status not in VALID_MAINTENANCE_STATUSES:
        errors["status"] = "Status must be Pending, In Progress, Completed, or Cancelled."

    if start_date and end_date and end_date < start_date:
        errors["end_date"] = "End date cannot be before start date."

    return {
        "vehicle_id": vehicle_id,
        "issue": issue,
        "description": description,
        "status": status,
        "cost": cost,
        "start_date": start_date,
        "end_date": end_date,
    }, errors


def filtered_vehicle_query() -> Any:
    """Apply dashboard vehicle filters."""
    query = Vehicle.query
    vehicle_type = normalize_string(request.args.get("vehicle_type"))
    status = normalize_string(request.args.get("status"))
    region = normalize_string(request.args.get("region"))

    if vehicle_type:
        query = query.filter(Vehicle.type == vehicle_type)
    if status:
        query = query.filter(Vehicle.status == status)
    if region:
        query = query.filter(Vehicle.region == region)

    return query


# #########################################################
# Fuel APIs
# #########################################################

@app.get("/fuel")
def fuel_page():
    """Render the Fuel & Expense Management page."""
    return render_template("fuel.html")


@app.get("/api/fuel")
@jwt_required()
def list_fuel_logs():
    """Return fuel logs visible to the authenticated user."""
    user = current_user_from_jwt()
    if user is None:
        return error_response("User not found.", {"user": "User no longer exists."}, 404)

    logs = fuel_query_for_role(user).order_by(FuelLog.fuel_date.desc(), FuelLog.id.desc()).all()
    return success_response(
        "Fuel logs retrieved successfully.",
        {"fuel_logs": [serialize_fuel_log(log) for log in logs]},
    )


@app.post("/api/fuel")
@jwt_required()
def create_fuel_log():
    """Create a fuel log with role-aware validation."""
    user = current_user_from_jwt()
    if user is None:
        return error_response("User not found.", {"user": "User no longer exists."}, 404)

    if current_role() not in {"Fleet Manager", "Financial Analyst", "Driver"}:
        return error_response("Forbidden.", {"role": "You cannot create fuel logs."}, 403)

    payload, errors = validate_fuel_payload(get_request_data(), user)
    if errors:
        return error_response("Validation failed.", errors, 400)

    fuel_log = FuelLog(recorded_by=user.id, **payload)
    db.session.add(fuel_log)
    db.session.commit()
    return success_response("Fuel log created successfully.", {"fuel_log": serialize_fuel_log(fuel_log)}, 201)


@app.put("/api/fuel/<int:fuel_log_id>")
@jwt_required()
def update_fuel_log(fuel_log_id: int):
    """Update an existing fuel log."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can edit fuel logs."}, 403)

    user = current_user_from_jwt()
    fuel_log = db.session.get(FuelLog, fuel_log_id)
    if fuel_log is None:
        return error_response("Fuel log not found.", {"fuel_log": "Fuel log does not exist."}, 404)

    payload, errors = validate_fuel_payload(get_request_data(), user, fuel_log_id)
    if errors:
        return error_response("Validation failed.", errors, 400)

    for key, value in payload.items():
        setattr(fuel_log, key, value)
    db.session.commit()
    return success_response("Fuel log updated successfully.", {"fuel_log": serialize_fuel_log(fuel_log)})


@app.delete("/api/fuel/<int:fuel_log_id>")
@jwt_required()
def delete_fuel_log(fuel_log_id: int):
    """Delete a fuel log."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can delete fuel logs."}, 403)

    fuel_log = db.session.get(FuelLog, fuel_log_id)
    if fuel_log is None:
        return error_response("Fuel log not found.", {"fuel_log": "Fuel log does not exist."}, 404)

    db.session.delete(fuel_log)
    db.session.commit()
    return success_response("Fuel log deleted successfully.")


# #########################################################
# Expense APIs
# #########################################################

@app.get("/api/expenses")
@jwt_required()
def list_expenses():
    """Return expense logs."""
    expenses = Expense.query.order_by(Expense.expense_date.desc(), Expense.id.desc()).all()
    return success_response(
        "Expenses retrieved successfully.",
        {"expenses": [serialize_expense(expense) for expense in expenses]},
    )


@app.post("/api/expenses")
@jwt_required()
def create_expense():
    """Create an expense record."""
    user = current_user_from_jwt()
    if user is None:
        return error_response("User not found.", {"user": "User no longer exists."}, 404)

    if not can_create_expense():
        return error_response("Forbidden.", {"role": "You cannot create expenses."}, 403)

    payload, errors = validate_expense_payload(get_request_data())
    if errors:
        return error_response("Validation failed.", errors, 400)

    expense = Expense(created_by=user.id, **payload)
    db.session.add(expense)
    db.session.commit()
    return success_response("Expense created successfully.", {"expense": serialize_expense(expense)}, 201)


@app.put("/api/expenses/<int:expense_id>")
@jwt_required()
def update_expense(expense_id: int):
    """Update an expense record."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can edit expenses."}, 403)

    expense = db.session.get(Expense, expense_id)
    if expense is None:
        return error_response("Expense not found.", {"expense": "Expense does not exist."}, 404)

    payload, errors = validate_expense_payload(get_request_data())
    if errors:
        return error_response("Validation failed.", errors, 400)

    for key, value in payload.items():
        setattr(expense, key, value)
    db.session.commit()
    return success_response("Expense updated successfully.", {"expense": serialize_expense(expense)})


@app.delete("/api/expenses/<int:expense_id>")
@jwt_required()
def delete_expense(expense_id: int):
    """Delete an expense record."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can delete expenses."}, 403)

    expense = db.session.get(Expense, expense_id)
    if expense is None:
        return error_response("Expense not found.", {"expense": "Expense does not exist."}, 404)

    db.session.delete(expense)
    db.session.commit()
    return success_response("Expense deleted successfully.")


# #########################################################
# Dashboard Cost APIs
# #########################################################

@app.get("/api/vehicle-cost/<int:vehicle_id>")
@jwt_required()
def get_vehicle_cost(vehicle_id: int):
    """Return cost and efficiency summary for one vehicle."""
    vehicle = db.session.get(Vehicle, vehicle_id)
    if vehicle is None:
        return error_response("Vehicle not found.", {"vehicle_id": "Vehicle does not exist."}, 404)

    return success_response(
        "Vehicle cost summary retrieved successfully.",
        {
            "vehicle_id": vehicle.id,
            "vehicle": vehicle.vehicle_number,
            **vehicle_cost_summary(vehicle.id),
        },
    )


@app.get("/api/dashboard/fuel-summary")
@jwt_required()
def get_fuel_dashboard_summary():
    """Return dashboard KPI summary for fuel and maintenance costs."""
    today = date.today()
    today_fuel_cost = round(
        sum(log.cost for log in FuelLog.query.filter_by(fuel_date=today).all()),
        2,
    )
    today_maintenance_cost = round(
        sum(
            expense.amount
            for expense in Expense.query.filter_by(
                expense_date=today,
                expense_type="Maintenance",
            ).filter(Expense.status != "Rejected").all()
        ),
        2,
    )
    summary = vehicle_cost_summary()
    return success_response(
        "Fuel dashboard summary retrieved successfully.",
        {
            "today_fuel_cost": today_fuel_cost,
            "today_maintenance_cost": today_maintenance_cost,
            "operational_cost": summary["operational_cost"],
            "average_fuel_efficiency": summary["fuel_efficiency"],
        },
    )


# #########################################################
# Maintenance APIs
# #########################################################

@app.get("/api/maintenance")
@jwt_required()
def list_maintenance():
    """Return maintenance records."""
    records = Maintenance.query.order_by(Maintenance.start_date.desc(), Maintenance.id.desc()).all()
    return success_response(
        "Maintenance records retrieved successfully.",
        {"maintenance": [serialize_maintenance(record) for record in records]},
    )


@app.post("/api/maintenance")
@jwt_required()
def create_maintenance():
    """Create a maintenance record and move vehicle to In Shop."""
    if current_role() not in {"Fleet Manager", "Safety Officer"}:
        return error_response("Forbidden.", {"role": "You cannot create maintenance records."}, 403)

    payload, errors = validate_maintenance_payload(get_request_data())
    if errors:
        return error_response("Validation failed.", errors, 400)

    record = Maintenance(**payload)
    vehicle = db.session.get(Vehicle, payload["vehicle_id"])
    if vehicle:
        vehicle.status = "In Shop"

    db.session.add(record)
    db.session.commit()
    return success_response(
        "Maintenance record created successfully.",
        {"maintenance": serialize_maintenance(record)},
        201,
    )


@app.put("/api/maintenance/<int:maintenance_id>")
@jwt_required()
def update_maintenance(maintenance_id: int):
    """Update a maintenance record."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can edit maintenance records."}, 403)

    record = db.session.get(Maintenance, maintenance_id)
    if record is None:
        return error_response("Maintenance not found.", {"maintenance": "Maintenance record does not exist."}, 404)

    payload, errors = validate_maintenance_payload(get_request_data())
    if errors:
        return error_response("Validation failed.", errors, 400)

    for key, value in payload.items():
        setattr(record, key, value)

    vehicle = db.session.get(Vehicle, record.vehicle_id)
    if vehicle:
        vehicle.status = "Available" if record.status in {"Completed", "Cancelled"} else "In Shop"

    db.session.commit()
    return success_response(
        "Maintenance record updated successfully.",
        {"maintenance": serialize_maintenance(record)},
    )


@app.delete("/api/maintenance/<int:maintenance_id>")
@jwt_required()
def delete_maintenance(maintenance_id: int):
    """Delete a maintenance record."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can delete maintenance records."}, 403)

    record = db.session.get(Maintenance, maintenance_id)
    if record is None:
        return error_response("Maintenance not found.", {"maintenance": "Maintenance record does not exist."}, 404)

    db.session.delete(record)
    db.session.commit()
    return success_response("Maintenance record deleted successfully.")


# #########################################################
# Trip Management APIs
# #########################################################

@app.get("/api/trips")
@jwt_required()
def list_trips():
    """Return trip records."""
    trips = Trip.query.order_by(Trip.created_at.desc(), Trip.id.desc()).all()
    return success_response(
        "Trips retrieved successfully.",
        {"trips": [serialize_trip(trip) for trip in trips]},
    )


@app.post("/api/trips")
@jwt_required()
def create_trip():
    """Create a trip with driver and vehicle dispatch validation."""
    if current_role() not in {"Fleet Manager", "Safety Officer"}:
        return error_response("Forbidden.", {"role": "You cannot create trips."}, 403)

    payload, errors = validate_trip_payload(get_request_data())
    if errors:
        return error_response("Validation failed.", errors, 400)

    trip = Trip(**payload)
    db.session.add(trip)
    db.session.flush()
    apply_trip_vehicle_status(trip)
    db.session.commit()
    return success_response("Trip created successfully.", {"trip": serialize_trip(trip)}, 201)


@app.put("/api/trips/<int:trip_id>")
@jwt_required()
def update_trip(trip_id: int):
    """Update a trip."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can edit trips."}, 403)

    trip = db.session.get(Trip, trip_id)
    if trip is None:
        return error_response("Trip not found.", {"trip": "Trip does not exist."}, 404)

    previous_vehicle = trip.vehicle
    payload, errors = validate_trip_payload(get_request_data(), trip_id)
    if errors:
        return error_response("Validation failed.", errors, 400)

    for key, value in payload.items():
        setattr(trip, key, value)

    if previous_vehicle and previous_vehicle.id != trip.vehicle_id and previous_vehicle.status == "On Trip":
        previous_vehicle.status = "Available"

    apply_trip_vehicle_status(trip)
    db.session.commit()
    return success_response("Trip updated successfully.", {"trip": serialize_trip(trip)})


@app.delete("/api/trips/<int:trip_id>")
@jwt_required()
def delete_trip(trip_id: int):
    """Delete a trip."""
    if not can_manage_records():
        return error_response("Forbidden.", {"role": "Only Fleet Manager can delete trips."}, 403)

    trip = db.session.get(Trip, trip_id)
    if trip is None:
        return error_response("Trip not found.", {"trip": "Trip does not exist."}, 404)

    if trip.vehicle and trip.vehicle.status == "On Trip":
        trip.vehicle.status = "Available"

    db.session.delete(trip)
    db.session.commit()
    return success_response("Trip deleted successfully.")


# #########################################################
# Dashboard APIs
# #########################################################

@app.get("/api/dashboard")
@jwt_required()
def get_dashboard():
    """Return filtered fleet dashboard KPIs."""
    vehicles = filtered_vehicle_query().all()
    vehicle_ids = [vehicle.id for vehicle in vehicles]
    total_vehicles = len(vehicles)
    active_available = len([
        vehicle
        for vehicle in vehicles
        if vehicle.status in {"Active", "Available"}
    ])
    in_shop = len([vehicle for vehicle in vehicles if vehicle.status == "In Shop"])
    vehicles_on_trip = len([vehicle for vehicle in vehicles if vehicle.status == "On Trip"])

    driver_role = Role.query.filter_by(role_name="Driver").first()
    total_drivers = User.query.filter_by(role_id=driver_role.id).count() if driver_role else 0
    drivers_on_duty = len({
        trip.assigned_driver_id
        for trip in Trip.query.filter(
            Trip.status == "Dispatched",
            Trip.assigned_driver_id.isnot(None),
        ).all()
    })

    trip_query = Trip.query
    if vehicle_ids:
        trip_query = trip_query.filter(Trip.vehicle_id.in_(vehicle_ids))
    elif request.args:
        trip_query = trip_query.filter(False)

    active_trips = trip_query.filter(Trip.status == "Dispatched").count()
    pending_trips = trip_query.filter(Trip.status == "Draft").count()
    utilization = round((vehicles_on_trip / total_vehicles) * 100, 2) if total_vehicles else 0
    recent_trips = (
        trip_query.order_by(Trip.created_at.desc(), Trip.id.desc())
        .limit(10)
        .all()
    )

    return success_response(
        "Dashboard retrieved successfully.",
        {
            "filters": {
                "vehicle_type": normalize_string(request.args.get("vehicle_type")),
                "status": normalize_string(request.args.get("status")),
                "region": normalize_string(request.args.get("region")),
            },
            "kpis": {
                "total_vehicles": total_vehicles,
                "active_available_vehicles": active_available,
                "vehicles_in_shop": in_shop,
                "total_drivers": total_drivers,
                "drivers_on_duty": drivers_on_duty,
                "active_trips": active_trips,
                "pending_trips": pending_trips,
                "fleet_utilization_percent": utilization,
            },
            "recent_trips": [serialize_trip(trip) for trip in recent_trips],
        },
    )


def seed_fleet_reference_data() -> None:
    """Seed minimal fleet records required by fuel and expense APIs."""
    vehicles = [
        ("TRK-1024", "Truck", "East", "Available"),
        ("BUS-2210", "Bus", "North", "Available"),
        ("VAN-7781", "Van", "South", "Available"),
        ("TRK-0009", "Truck", "West", "Retired"),
        ("BUS-9090", "Bus", "East", "In Shop"),
    ]

    for vehicle_number, vehicle_type, region, status in vehicles:
        vehicle = Vehicle.query.filter_by(vehicle_number=vehicle_number).first()
        if vehicle is None:
            db.session.add(
                Vehicle(
                    vehicle_number=vehicle_number,
                    type=vehicle_type,
                    region=region,
                    status=status,
                )
            )
        else:
            vehicle.type = vehicle.type or vehicle_type
            vehicle.region = vehicle.region or region

    db.session.flush()

    active_vehicle = Vehicle.query.filter_by(vehicle_number="TRK-1024").first()
    if active_vehicle and Trip.query.filter_by(trip_code="TRIP-3482").first() is None:
        db.session.add(
            Trip(
                trip_code="TRIP-3482",
                vehicle_id=active_vehicle.id,
                source="Central Depot",
                destination="Industrial Park",
                planned_distance=240,
                cargo_weight=3200,
                status="Draft",
            )
        )

    db.session.commit()


def existing_columns(table_name: str) -> set[str]:
    """Return existing SQLite columns for a table."""
    rows = db.session.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
    return {row[1] for row in rows}


def add_column_if_missing(table_name: str, column_name: str, ddl: str) -> None:
    """Add a SQLite column only when it does not already exist."""
    if column_name not in existing_columns(table_name):
        db.session.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {ddl}"))
        db.session.commit()


def migrate_fleet_schema() -> None:
    """Add new dashboard/trip columns to existing SQLite tables."""
    table_names = {
        row[0]
        for row in db.session.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'")
        ).fetchall()
    }

    if "vehicles" in table_names:
        add_column_if_missing("vehicles", "type", "type VARCHAR(40) NOT NULL DEFAULT 'Truck'")
        add_column_if_missing("vehicles", "region", "region VARCHAR(80) NOT NULL DEFAULT 'East'")

    if "trips" in table_names:
        add_column_if_missing("trips", "source", "source VARCHAR(120) NOT NULL DEFAULT 'Depot'")
        add_column_if_missing(
            "trips",
            "destination",
            "destination VARCHAR(120) NOT NULL DEFAULT 'Destination'",
        )
        add_column_if_missing(
            "trips",
            "planned_distance",
            "planned_distance FLOAT NOT NULL DEFAULT 0",
        )
        add_column_if_missing(
            "trips",
            "cargo_weight",
            "cargo_weight FLOAT NOT NULL DEFAULT 0",
        )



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
        migrate_fleet_schema()
        seed_roles()
        seed_fleet_reference_data()


initialize_database()


# Main

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
