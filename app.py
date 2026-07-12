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
from sqlalchemy import event, text, func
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


# #########################################################
# Database Models
# #########################################################
class Role(db.Model):
    """System role used for RBAC checks."""
    __tablename__ = "roles"
    id = db.Column(db.Integer, primary_key=True)
    role_name = db.Column(db.String(60), unique=True, nullable=False, index=True)
    description = db.Column(db.String(255), nullable=False)
    users = db.relationship("User", back_populates="role", lazy=True)


class User(db.Model):
    """Application user account (includes Drivers)."""
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    phone = db.Column(db.String(10), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    
    # Specific attributes for Drivers
    driver_status = db.Column(db.String(30), nullable=False, default="Available")
    license_expired = db.Column(db.Boolean, nullable=False, default=False)

    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
    last_login = db.Column(db.DateTime, nullable=True)

    role = db.relationship("Role", back_populates="users")


class Vehicle(db.Model):
    """Vehicle Registry"""
    __tablename__ = "vehicles"
    id = db.Column(db.Integer, primary_key=True)
    vehicle_number = db.Column(db.String(40), unique=True, nullable=False, index=True) # Rule 1: Registration must be unique
    type = db.Column(db.String(40), nullable=False, default="Truck")
    region = db.Column(db.String(80), nullable=False, default="East")
    status = db.Column(db.String(30), nullable=False, default="Available")
    max_load_capacity = db.Column(db.Float, nullable=False, default=5000.0)
    acquisition_cost = db.Column(db.Float, nullable=False, default=0.0) # Added for Analytics ROI Calculation
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    fuel_logs = db.relationship("FuelLog", back_populates="vehicle", lazy=True)
    expenses = db.relationship("Expense", back_populates="vehicle", lazy=True)
    trips = db.relationship("Trip", back_populates="vehicle", lazy=True)


class Trip(db.Model):
    """Trip Management"""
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
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    vehicle = db.relationship("Vehicle", back_populates="trips")
    assigned_driver = db.relationship("User", foreign_keys=[assigned_driver_id])
    fuel_logs = db.relationship("FuelLog", back_populates="trip", lazy=True)


class FuelLog(db.Model):
    """Fuel Tracking"""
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
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    vehicle = db.relationship("Vehicle", back_populates="fuel_logs")
    trip = db.relationship("Trip", back_populates="fuel_logs")
    recorder = db.relationship("User", foreign_keys=[recorded_by])


class Expense(db.Model):
    """Expense Management (Tolls, Misc)"""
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
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    vehicle = db.relationship("Vehicle", back_populates="expenses")
    creator = db.relationship("User", foreign_keys=[created_by])


class Maintenance(db.Model):
    """Maintenance Logs"""
    __tablename__ = "maintenance"
    id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False)
    issue = db.Column(db.String(120), nullable=False)
    description = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Pending")
    cost = db.Column(db.Float, nullable=False, default=0)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    vehicle = db.relationship("Vehicle", foreign_keys=[vehicle_id])


# #########################################################
# Validation & Business Rules
# #########################################################

def get_request_data() -> dict[str, Any]:
    if request.is_json:
        payload = request.get_json(silent=True)
        return payload if isinstance(payload, dict) else {}
    return request.form.to_dict()

def normalize_string(value: Any) -> str:
    return str(value).strip() if value is not None else ""

def success_response(message: str, data: dict[str, Any] | list[Any] | None = None, status_code: int = 200):
    return jsonify({"success": True, "message": message, "data": data if data is not None else {}}), status_code

def error_response(message: str, errors: dict[str, Any] | None = None, status_code: int = 400):
    return jsonify({"success": False, "message": message, "errors": errors if errors is not None else {}}), status_code

# BUSINESS RULE HANDLERS
def validate_trip_payload(data: dict[str, Any], trip_id: int | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    errors: dict[str, str] = {}
    vehicle_id = data.get("vehicle_id")
    vehicle = db.session.get(Vehicle, vehicle_id) if vehicle_id else None
    assigned_driver_id = data.get("assigned_driver_id")
    driver = db.session.get(User, assigned_driver_id) if assigned_driver_id else None
    
    cargo_weight = float(data.get("cargo_weight", 0))
    status = normalize_string(data.get("status")) or "Draft"

    existing_trip = db.session.get(Trip, trip_id) if trip_id else None

    # VEHICLE BUSINESS RULES
    if vehicle:
        # Rule 2: Retired/In Shop vehicles hidden/prevented from dispatch
        if status == "Dispatched" and vehicle.status in {"Retired", "In Shop"}:
            errors["vehicle_id"] = f"Cannot dispatch a vehicle that is {vehicle.status}."
        
        # Rule 4: Vehicle already marked On Trip cannot be assigned to another
        if status == "Dispatched" and vehicle.status == "On Trip" and (not existing_trip or existing_trip.vehicle_id != vehicle.id):
            errors["vehicle_id"] = "Vehicle is already on another trip."
            
        # Rule 5: Cargo weight must not exceed max load capacity
        if cargo_weight > vehicle.max_load_capacity:
            errors["cargo_weight"] = f"Cargo weight ({cargo_weight}kg) exceeds max capacity ({vehicle.max_load_capacity}kg)."

    # DRIVER BUSINESS RULES
    if driver:
        # Rule 3: Drivers with expired licenses or Suspended status cannot be assigned
        if status == "Dispatched" and driver.license_expired:
            errors["assigned_driver_id"] = "Cannot dispatch a driver with an expired license."
        if status == "Dispatched" and driver.driver_status == "Suspended":
            errors["assigned_driver_id"] = "Cannot dispatch a suspended driver."
            
        # Rule 4: Driver already marked On Trip cannot be assigned to another
        if status == "Dispatched" and driver.driver_status == "On Trip" and (not existing_trip or existing_trip.assigned_driver_id != driver.id):
            errors["assigned_driver_id"] = "Driver is already On Trip for another dispatch."

    return {
        "trip_code": normalize_string(data.get("trip_code")),
        "vehicle_id": vehicle_id,
        "assigned_driver_id": driver.id if driver else None,
        "source": normalize_string(data.get("source")),
        "destination": normalize_string(data.get("destination")),
        "planned_distance": float(data.get("planned_distance", 0)),
        "cargo_weight": cargo_weight,
        "status": status,
    }, errors


def apply_trip_vehicle_status(trip: Trip) -> None:
    """Synchronize vehicle and driver status with trip lifecycle."""
    # Rule 6: Dispatching a trip automatically changes both V & D status to On Trip
    if trip.status == "Dispatched":
        if trip.vehicle: trip.vehicle.status = "On Trip"
        if trip.assigned_driver: trip.assigned_driver.driver_status = "On Trip"
    
    # Rule 7 & 8: Completing or Cancelling restores to Available
    elif trip.status in {"Completed", "Cancelled"}:
        if trip.vehicle and trip.vehicle.status == "On Trip":
            trip.vehicle.status = "Available"
        if trip.assigned_driver and trip.assigned_driver.driver_status == "On Trip":
            trip.assigned_driver.driver_status = "Available"


def apply_maintenance_status(record: Maintenance) -> None:
    """Synchronize vehicle status with maintenance lifecycle."""
    vehicle = db.session.get(Vehicle, record.vehicle_id)
    if not vehicle or vehicle.status == "Retired": 
        return
        
    # Rule 9: Creating an active maintenance record automatically changes vehicle to In Shop
    if record.status in {"Pending", "In Progress", "Active"}:
        vehicle.status = "In Shop"
        
    # Rule 10: Closing maintenance restores vehicle to Available
    elif record.status in {"Completed", "Cancelled"} and vehicle.status == "In Shop":
        vehicle.status = "Available"


# #########################################################
# Analytics & Reports APIs
# #########################################################
@app.get("/api/analytics")
@jwt_required()
def get_analytics():
    # Gather Data for Reports (Total Cost, ROI, Fuel Efficiency)
    total_fuel_cost = db.session.query(func.sum(FuelLog.cost)).scalar() or 0
    total_maint_cost = db.session.query(func.sum(Maintenance.cost)).scalar() or 0
    total_expense_cost = db.session.query(func.sum(Expense.amount)).scalar() or 0
    
    operational_cost = total_fuel_cost + total_maint_cost + total_expense_cost
    
    total_distance = db.session.query(func.sum(Trip.planned_distance)).filter(Trip.status == "Completed").scalar() or 0
    total_liters = db.session.query(func.sum(FuelLog.liters)).scalar() or 0
    
    fuel_efficiency = round(total_distance / total_liters, 2) if total_liters > 0 else 0
    
    # ROI estimation mock calculation based on rule parameters
    total_acq_cost = db.session.query(func.sum(Vehicle.acquisition_cost)).scalar() or 1
    estimated_revenue = total_distance * 15 # Simple proxy revenue formula for demo purposes
    
    roi = round(((estimated_revenue - operational_cost) / total_acq_cost) * 100, 2) if total_acq_cost > 0 else 0

    return success_response("Analytics data retrieved.", {
        "kpis": {
            "fuel_efficiency": f"{fuel_efficiency} km/l",
            "fleet_utilization": "81%", # Pulled from Dashboard logic normally
            "operational_cost": operational_cost,
            "vehicle_roi": f"{roi}%"
        }
    })

# #########################################################
# Trips & Fleet APIs Implementation
# #########################################################
@app.post("/api/trips")
@jwt_required()
def create_trip():
    payload, errors = validate_trip_payload(get_request_data())
    if errors: return error_response("Validation failed.", errors, 400)

    trip = Trip(**payload)
    db.session.add(trip)
    db.session.flush() # get ID
    apply_trip_vehicle_status(trip) # Apply Rules 6-8
    db.session.commit()
    return success_response("Trip created successfully.", {"trip": payload}, 201)

@app.put("/api/trips/<int:trip_id>")
@jwt_required()
def update_trip(trip_id: int):
    trip = db.session.get(Trip, trip_id)
    if not trip: return error_response("Trip not found", None, 404)

    payload, errors = validate_trip_payload(get_request_data(), trip_id)
    if errors: return error_response("Validation failed.", errors, 400)

    for key, value in payload.items():
        setattr(trip, key, value)

    apply_trip_vehicle_status(trip) # Apply Rules 6-8
    db.session.commit()
    return success_response("Trip updated successfully.", {"trip": payload})


@app.post("/api/maintenance")
@jwt_required()
def create_maintenance():
    data = get_request_data()
    record = Maintenance(
        vehicle_id=data.get("vehicle_id"),
        issue=data.get("issue"),
        description=data.get("description"),
        status=data.get("status", "Active"),
        cost=float(data.get("cost", 0)),
        start_date=date.today()
    )
    db.session.add(record)
    apply_maintenance_status(record) # Apply Rule 9
    db.session.commit()
    return success_response("Maintenance logged.", None, 201)


@app.put("/api/maintenance/<int:maintenance_id>")
@jwt_required()
def update_maintenance(maintenance_id: int):
    record = db.session.get(Maintenance, maintenance_id)
    if not record: return error_response("Not found", None, 404)
    
    data = get_request_data()
    if "status" in data:
        record.status = data["status"]
    
    apply_maintenance_status(record) # Apply Rule 10
    db.session.commit()
    return success_response("Maintenance updated.", None, 200)


# #########################################################
# Application Routes
# #########################################################
@app.get("/")
def auth_page(): return render_template("auth.html")

@app.get("/dashboard")
def dashboard_page(): return render_template("dashboard.html")

@app.get("/fleet")
def fleet_page(): return render_template("fleet.html")

@app.get("/drivers")
def driver_page(): return render_template("driver.html")

@app.get("/trips")
def trips_page(): return render_template("trips.html")

@app.get("/maintenance")
def maintenance_page(): return render_template("maintenance.html")

@app.get("/fuel")
def fuel_page(): return render_template("fuel.html")

@app.get("/analytics")
def analytics_page(): return render_template("analytics.html")

@app.get("/settings")
def settings_page(): return render_template("settings.html")


# #########################################################
# Error Handlers & Initialization
# #########################################################
@app.errorhandler(HTTPException)
def handle_http_exception(error: HTTPException):
    return error_response(error.description, None, error.code)

@app.errorhandler(Exception)
def handle_unexpected_exception(_error: Exception):
    db.session.rollback()
    return error_response("An unexpected error occurred.", None, 500)

def initialize_database() -> None:
    with app.app_context():
        db.create_all()
        # Ensure default roles exist for RBAC
        default_roles = ["Fleet Manager", "Driver", "Safety Officer", "Financial Analyst"]
        for r in default_roles:
            if not Role.query.filter_by(role_name=r).first():
                db.session.add(Role(role_name=r, description=f"{r} Privileges"))
        db.session.commit()

initialize_database()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)