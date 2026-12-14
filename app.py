import base64
import io
import json
import os
import re
import threading
import traceback
import webbrowser
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from flask import (
    Flask, abort, flash, jsonify, redirect, render_template, request,
    send_file, session, url_for
)
import qrcode
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_connection, init_db
from ai_assistant import ai_assistant
import auth_service
import doctor_verification
import security_utils

app = Flask(__name__)

# Session and cookie security configuration
app.secret_key = os.environ.get("SECRET_KEY", "medicare_secure_session_key_2026")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("FLASK_ENV") == "production" or bool(os.environ.get("RENDER"))),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=6 * 1024 * 1024,  # 6 MB request cap
)

# Register CSRF helper in Jinja templates
app.jinja_env.globals["csrf_token"] = security_utils.generate_csrf_token

# Ensure database tables and non-destructive migrations exist upon start
try:
    init_db()
except Exception as _db_init_err:
    print(f"[!] Database startup notice: {_db_init_err}")


# ============================================================================
# SECURITY HEADERS & CSRF ENFORCEMENT
# ============================================================================

@app.before_request
def enforce_csrf():
    """Validate CSRF token on state-changing requests."""
    if app.config.get("WTF_CSRF_ENABLED") is False:
        return
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not security_utils.validate_csrf_token(submitted):
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"error": "Invalid or missing CSRF token", "status": 403}), 403
            flash("Security check failed (invalid or expired form token). Please try again.", "error")
            return redirect(request.referrer or url_for("home")), 403


@app.after_request
def apply_security_headers(response):
    """Apply baseline security headers across all responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


# ============================================================================
# AUTHORIZATION DECORATORS & ACCESS CONTROL HELPERS
# ============================================================================

def _redirect_for_role(role):
    if role == "doctor":
        return redirect(url_for("doctor_dashboard"))
    if role == "authority":
        return redirect(url_for("authority_dashboard"))
    if role == "patient":
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


def login_required(f):
    """Requires user to be authenticated in session."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"error": "Authentication required", "status": 401}), 401
            flash("Please sign in to access your MEDICARE portal.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


def role_required(*allowed_roles):
    """Restricts route to specified roles ('doctor', 'authority', 'patient')."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not session.get("logged_in"):
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"error": "Authentication required", "status": 401}), 401
                flash("Please sign in to access this portal.", "error")
                if allowed_roles == ("authority",):
                    return redirect(url_for("authority_login"))
                return redirect(url_for("login"))

            user_role = session.get("role")
            if user_role not in allowed_roles:
                auth_service.log_audit_event(
                    action="UNAUTHORIZED_PORTAL_ACCESS_ATTEMPT",
                    user_id=session.get("user_id") or session.get("patient_id"),
                    user_role=user_role,
                    ip_address=request.remote_addr,
                    details=f"Attempted access to {request.path} (Allowed: {allowed_roles})",
                )
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"error": "Forbidden: Insufficient privileges", "status": 403}), 403

                flash("Access Denied: You do not have permission to view that portal.", "error")
                return _redirect_for_role(user_role), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def verify_patient_access(patient_id):
    """
    Enforces Strict Patient Data Privacy & IDOR Prevention:
    - Unauthenticated: 401
    - Patient: Can ONLY access their own patient_id (403 otherwise)
    - Doctor: Can ONLY access assigned patients when VERIFIED (403 otherwise)
    - Authority: Allowed (Audit monitored)
    """
    is_allowed, reason, status_code = auth_service.can_user_access_patient(session, patient_id)
    if not is_allowed:
        auth_service.log_audit_event(
            action="PATIENT_IDOR_BLOCKED",
            user_id=session.get("user_id") or session.get("patient_id"),
            user_role=session.get("role"),
            ip_address=request.remote_addr,
            details=f"Target Patient ID: {patient_id}. Reason: {reason}",
        )
        if request.path.startswith("/api/") or request.is_json:
            return False, (jsonify({"error": reason, "status": status_code}), status_code)
        flash(reason, "error")
        return False, (render_template("404.html", error_message=reason), status_code)
    return True, None


def get_patient_by_id(patient_id):
    """Retrieve patient record by ID from database (excluding sensitive raw tokens in views)."""
    if not patient_id:
        return None
    conn = get_connection()
    if not conn:
        return None
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM patients WHERE id = %s", (patient_id,))
        p = cur.fetchone()
        cur.close()
        conn.close()
        return p
    except Exception as e:
        print(f"[!] Patient retrieval error: {e}")
        try:
            conn.close()
        except Exception:
            pass
        return None


def get_base_url():
    """Determine application public base URL dynamically."""
    env_url = os.environ.get("RENDER_EXTERNAL_URL") or os.environ.get("APP_URL")
    if env_url:
        return env_url.rstrip("/")
    try:
        if request and request.host_url:
            return request.host_url.rstrip("/")
    except Exception:
        pass
    return "http://127.0.0.1:5000"


def generate_qr_base64(patient):
    """Generate scannable Emergency QR code for authorized patient profile (never includes Aadhaar)."""
    if not patient:
        return ""

    base_url = get_base_url()
    patient_id_formatted = f"P{int(patient['id']):05d}"
    qr_data = (
        f"MEDICARE SECURE HEALTH ID\n"
        f"ID: {patient_id_formatted}\n"
        f"Name: {patient.get('full_name', '')}\n"
        f"Blood: {patient.get('blood_group', 'Unknown')}\n"
        f"DOB: {patient.get('dob', 'N/A')} (Age: {patient.get('age', 'N/A')})\n"
        f"Allergies: {patient.get('allergies', 'None')}\n"
        f"Conditions: {patient.get('existing_conditions', 'None')}\n"
        f"Emergency Contact: {patient.get('emergency_name', 'N/A')} ({patient.get('emergency_relationship', '')}) - {patient.get('emergency_number', 'N/A')}\n"
        f"Verified Portal: {base_url}/health-profile/{patient.get('id')}"
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(qr_data)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#245682", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    img_b64 = base64.b64encode(buffer.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{img_b64}"


def _max_adult_dob_str():
    today = date.today()
    try:
        cutoff = today.replace(year=today.year - 18)
    except ValueError:
        # Handle Feb 29 leap year safely
        cutoff = today.replace(year=today.year - 18, day=28)
    return cutoff.strftime("%Y-%m-%d")


def _safe_json_loads(raw_text, default=None):
    if not raw_text:
        return default
    try:
        return json.loads(raw_text)
    except Exception:
        return default


# ============================================================================
# PUBLIC HOMEPAGE & ENTRY FLOWS
# ============================================================================

@app.route("/")
def home():
    """Public Homepage: Only Get Started, Login, and upper-right Authority Portal."""
    return render_template("intro.html")


@app.route("/get-started")
def get_started():
    """Registration role chooser: Register as Doctor or Register as User."""
    return render_template("get_started.html")


# ============================================================================
# DOCTOR REGISTRATION, OCR & VERIFICATION PIPELINE
# ============================================================================

@app.route("/doctor-registration")
def doctor_registration_view():
    return render_template(
        "doctor_registration.html",
        councils=doctor_verification.INDIAN_MEDICAL_COUNCILS,
        states=doctor_verification.INDIAN_STATES,
        qualifications=doctor_verification.MEDICAL_QUALIFICATIONS,
        specializations=doctor_verification.SPECIALIZATIONS,
        current_year=date.today().year,
    )


@app.route("/doctor-register", methods=["POST"])
def doctor_register():
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    dob = request.form.get("dob", "").strip()
    license_number = request.form.get("license_number", "").strip().upper()
    state_medical_council = request.form.get("state_medical_council", "").strip()
    state = request.form.get("state", "").strip()
    medical_qualification = request.form.get("medical_qualification", "").strip()
    specialization = request.form.get("specialization", "").strip()
    university_name = request.form.get("university_name", "").strip()
    year_of_passing_raw = request.form.get("year_of_passing", "").strip()
    raw_password = request.form.get("password", "").strip()
    confirm_password = request.form.get("confirm_password", "").strip()

    def _fail(msg, code=400):
        flash(msg, "error")
        return (
            render_template(
                "doctor_registration.html",
                councils=doctor_verification.INDIAN_MEDICAL_COUNCILS,
                states=doctor_verification.INDIAN_STATES,
                qualifications=doctor_verification.MEDICAL_QUALIFICATIONS,
                specializations=doctor_verification.SPECIALIZATIONS,
                current_year=date.today().year,
            ),
            code,
        )

    required_vals = [
        full_name, email, phone, dob, license_number,
        state_medical_council, state, medical_qualification,
        specialization, university_name, year_of_passing_raw, raw_password,
    ]
    if any(not v for v in required_vals):
        return _fail("All doctor registration fields and certificate upload are required.")

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return _fail("Please provide a valid email address.")

    if len(re.sub(r"\D", "", phone)) < 10:
        return _fail("Please enter a valid contact phone number (at least 10 digits).")

    ok_dob, doc_age, dob_err = security_utils.validate_adult_dob(dob, min_age=21)
    if not ok_dob:
        return _fail(f"Invalid Date of Birth for medical practitioner: {dob_err}")

    try:
        year_of_passing = int(year_of_passing_raw)
        if year_of_passing < 1950 or year_of_passing > date.today().year:
            return _fail("Please enter a valid Year of Passing.")
    except ValueError:
        return _fail("Year of Passing must be a valid year.")

    if len(raw_password) < 8:
        return _fail("Doctor account password must be at least 8 characters long.")
    if confirm_password and raw_password != confirm_password:
        return _fail("Passwords do not match.")

    conn = get_connection()
    if not conn:
        return _fail("Database connection error.", 500)

    cur = conn.cursor()
    # Prevent duplicate email or duplicate medical registration number
    cur.execute("SELECT id FROM users WHERE email = %s", (email,))
    if cur.fetchone():
        cur.close()
        conn.close()
        return _fail("An account with this email address already exists. Please log in.", 409)

    cur.execute(
        "SELECT id FROM users WHERE role = 'doctor' AND UPPER(TRIM(license_number)) = %s",
        (license_number,),
    )
    if cur.fetchone():
        cur.close()
        conn.close()
        return _fail("A doctor with this Medical Registration Number is already registered.", 409)

    # Validate & store uploaded registration certificate
    cert_file = request.files.get("certificate")
    ok_cert, cert_meta, cert_err = doctor_verification.save_certificate_file(cert_file)
    if not ok_cert:
        cur.close()
        conn.close()
        return _fail(cert_err)

    # Run real OCR extraction & comparison against submitted fields
    ocr_engine, ocr_raw_text, ocr_parsed = doctor_verification.extract_text_from_certificate(
        cert_meta["certificate_path"], cert_meta["certificate_mime"]
    )
    submitted_payload = {
        "full_name": full_name,
        "license_number": license_number,
        "state_medical_council": state_medical_council,
        "medical_qualification": medical_qualification,
        "university_name": university_name,
        "year_of_passing": year_of_passing,
    }
    comparison = doctor_verification.compare_ocr_with_submission(ocr_raw_text, submitted_payload)

    # Check Official Registry (NMC / NMR / State Medical Council)
    official_check = doctor_verification.check_official_medical_registry(
        license_number, state_medical_council, full_name
    )

    # Never mark VERIFIED based on format or OCR alone
    initial_status = "PENDING"
    password_hash = generate_password_hash(raw_password)

    try:
        cur.execute(
            """
            INSERT INTO users (
                email, password_hash, role, full_name, phone, dob,
                specialization, license_number, state_medical_council, state,
                medical_qualification, university_name, year_of_passing,
                verification_status, is_approved, is_active
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                email, password_hash, "doctor", full_name, phone, dob,
                specialization, license_number, state_medical_council, state,
                medical_qualification, university_name, year_of_passing,
                initial_status, False, True,
            ),
        )
        doctor_id = cur.lastrowid

        cur.execute(
            """
            INSERT INTO doctor_verifications (
                doctor_id, registration_number, state_medical_council,
                certificate_path, certificate_original_name, certificate_mime, certificate_sha256,
                ocr_engine, ocr_raw_text, ocr_extracted_json, comparison_json,
                official_check_status, official_check_details,
                verification_status, verification_source, verification_method, verification_notes
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                doctor_id,
                license_number,
                state_medical_council,
                cert_meta["certificate_path"],
                cert_meta["certificate_original_name"],
                cert_meta["certificate_mime"],
                cert_meta["certificate_sha256"],
                ocr_engine,
                ocr_raw_text,
                json.dumps(ocr_parsed),
                json.dumps(comparison),
                official_check["status"],
                official_check["details"],
                initial_status,
                official_check["source"],
                official_check["method"],
                "Submitted for Authority verification against official medical council records.",
            ),
        )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        cur.close()
        conn.close()
        return _fail(f"Registration could not be completed: {exc}", 500)

    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action="DOCTOR_REGISTRATION_SUBMITTED",
        user_id=doctor_id,
        user_role="doctor",
        ip_address=request.remote_addr,
        details=f"{full_name} ({email}) submitted Reg# {license_number} ({state_medical_council}). OCR={ocr_engine} ({comparison['match_percentage']}%). Status=PENDING.",
    )

    flash(
        "Doctor registration submitted! Your certificate underwent OCR extraction and is now PENDING official verification by Authority.",
        "success",
    )
    return redirect(url_for("login", tab="doctor"))


@app.route("/doctor/resubmit-certificate", methods=["POST"])
@role_required("doctor")
def doctor_resubmit_certificate():
    doctor_id = session.get("user_id")
    cert_file = request.files.get("certificate")
    ok_cert, cert_meta, cert_err = doctor_verification.save_certificate_file(cert_file)
    if not ok_cert:
        flash(cert_err, "error")
        return redirect(url_for("doctor_dashboard"))

    conn = get_connection()
    if not conn:
        flash("Database connection error.", "error")
        return redirect(url_for("doctor_dashboard"))

    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s AND role = 'doctor'", (doctor_id,))
    doc = cur.fetchone()
    if not doc:
        cur.close()
        conn.close()
        flash("Doctor profile not found.", "error")
        return redirect(url_for("doctor_dashboard"))

    ocr_engine, ocr_raw_text, ocr_parsed = doctor_verification.extract_text_from_certificate(
        cert_meta["certificate_path"], cert_meta["certificate_mime"]
    )
    comparison = doctor_verification.compare_ocr_with_submission(
        ocr_raw_text,
        {
            "full_name": doc.get("full_name", ""),
            "license_number": doc.get("license_number", ""),
            "state_medical_council": doc.get("state_medical_council", ""),
            "medical_qualification": doc.get("medical_qualification", ""),
            "university_name": doc.get("university_name", ""),
            "year_of_passing": doc.get("year_of_passing", ""),
        },
    )
    official_check = doctor_verification.check_official_medical_registry(
        doc.get("license_number", ""), doc.get("state_medical_council", ""), doc.get("full_name", "")
    )

    cur.execute(
        "UPDATE users SET verification_status = 'PENDING', is_approved = %s WHERE id = %s",
        (False, doctor_id),
    )
    cur.execute(
        """
        INSERT INTO doctor_verifications (
            doctor_id, registration_number, state_medical_council,
            certificate_path, certificate_original_name, certificate_mime, certificate_sha256,
            ocr_engine, ocr_raw_text, ocr_extracted_json, comparison_json,
            official_check_status, official_check_details,
            verification_status, verification_source, verification_method, verification_notes
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            doctor_id,
            doc.get("license_number") or "",
            doc.get("state_medical_council") or "",
            cert_meta["certificate_path"],
            cert_meta["certificate_original_name"],
            cert_meta["certificate_mime"],
            cert_meta["certificate_sha256"],
            ocr_engine,
            ocr_raw_text,
            json.dumps(ocr_parsed),
            json.dumps(comparison),
            official_check["status"],
            official_check["details"],
            "PENDING",
            official_check["source"],
            official_check["method"],
            "Updated certificate uploaded by practitioner for re-verification.",
        ),
    )
    conn.commit()
    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action="DOCTOR_CERTIFICATE_RESUBMITTED",
        user_id=doctor_id,
        user_role="doctor",
        ip_address=request.remote_addr,
        details=f"Resubmitted certificate {cert_meta['certificate_original_name']}. Status reset to PENDING.",
    )
    flash("Updated certificate uploaded and queued for Authority verification (PENDING).", "success")
    return redirect(url_for("doctor_dashboard"))


@app.route("/doctor/certificate")
@role_required("doctor")
def doctor_view_own_certificate():
    doctor_id = session.get("user_id")
    return _serve_doctor_certificate(doctor_id)


def _serve_doctor_certificate(doctor_id):
    conn = get_connection()
    if not conn:
        abort(500)
    cur = conn.cursor()
    cur.execute(
        """
        SELECT certificate_path, certificate_original_name, certificate_mime
        FROM doctor_verifications
        WHERE doctor_id = %s AND certificate_path IS NOT NULL
        ORDER BY id DESC LIMIT 1
        """,
        (doctor_id,),
    )
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row.get("certificate_path") or not os.path.isfile(row["certificate_path"]):
        abort(404)

    return send_file(
        row["certificate_path"],
        mimetype=row.get("certificate_mime") or "application/octet-stream",
        as_attachment=False,
        download_name=row.get("certificate_original_name") or "certificate",
    )


# ============================================================================
# AUTHENTICATION & LOGIN WORKFLOWS (Doctor, User, Separate Authority Login)
# ============================================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        role = request.form.get("role", "patient").strip().lower()

        if role == "authority":
            flash("Authority administrators must sign in through the dedicated Authority Portal.", "error")
            return redirect(url_for("authority_login"))

        # ---------------- DOCTOR LOGIN WORKFLOW ----------------
        if role == "doctor":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "").strip()

            if not email or not password:
                flash("Doctor email and password are required.", "error")
                return redirect(url_for("login", tab="doctor"))

            doctor_user, err_msg = auth_service.authenticate_user_credentials(email, password, required_role="doctor")
            if not doctor_user:
                flash(err_msg, "error")
                return redirect(url_for("login", tab="doctor"))

            sent, send_msg = auth_service.generate_and_dispatch_code(doctor_user, purpose="doctor_login")
            if not sent:
                flash(f"Security Notice: {send_msg}", "error")
                return redirect(url_for("login", tab="doctor"))

            session["pending_auth"] = {
                "user_id": doctor_user["id"],
                "email": doctor_user["email"],
                "role": "doctor",
                "name": doctor_user["full_name"],
                "purpose": "doctor_login",
            }
            flash(f"Access code sent to {doctor_user['email']}. Enter the 6-digit code below.", "success")
            return redirect(url_for("verify_code"))

        # ---------------- USER (PATIENT) LOGIN WORKFLOW ----------------
        else:
            identifier = request.form.get("identifier", "").strip()
            entered_pw = request.form.get("password", "").strip()

            if not identifier or not entered_pw:
                flash("Please enter your Patient ID, Mobile Number, or Email and your password.", "error")
                return redirect(url_for("login", tab="user"))

            conn = get_connection()
            patient = None
            if conn:
                cur = conn.cursor()
                clean_id = identifier.upper().replace("P", "")
                if clean_id.isdigit():
                    cur.execute("SELECT * FROM patients WHERE id = %s", (int(clean_id),))
                    patient = cur.fetchone()

                if not patient:
                    cur.execute(
                        "SELECT * FROM patients WHERE mobile = %s OR LOWER(email) = %s",
                        (identifier, identifier.lower()),
                    )
                    patient = cur.fetchone()
                cur.close()
                conn.close()

            if not patient:
                flash("No user account found matching your credentials.", "error")
                return redirect(url_for("login", tab="user"))

            stored_hash = patient.get("password_hash")
            plain_pw = patient.get("password")
            valid_pw = False

            if stored_hash and check_password_hash(stored_hash, entered_pw):
                valid_pw = True
            elif plain_pw and plain_pw == entered_pw:
                valid_pw = True
                new_hash = generate_password_hash(entered_pw)
                c_up = get_connection()
                if c_up:
                    cur_u = c_up.cursor()
                    cur_u.execute(
                        "UPDATE patients SET password_hash = %s, password = NULL WHERE id = %s",
                        (new_hash, patient["id"]),
                    )
                    c_up.commit()
                    cur_u.close()
                    c_up.close()

            if not valid_pw:
                auth_service.log_audit_event(
                    "PATIENT_FAILED_LOGIN",
                    user_id=patient["id"],
                    user_role="patient",
                    ip_address=request.remote_addr,
                )
                flash("Incorrect password for user account.", "error")
                return redirect(url_for("login", tab="user"))

            session.clear()
            session.permanent = True
            session["logged_in"] = True
            session["role"] = "patient"
            session["patient_id"] = patient["id"]
            session["user_name"] = patient.get("full_name")
            session["email"] = patient.get("email")

            auth_service.log_audit_event(
                "PATIENT_LOGIN_SUCCESS",
                user_id=patient["id"],
                user_role="patient",
                ip_address=request.remote_addr,
            )
            flash(f"Welcome back, {patient.get('full_name')}!", "success")
            return redirect(url_for("dashboard"))

    active_tab = request.args.get("tab", "").strip().lower()
    open_form = active_tab in ("doctor", "patient", "user")
    return render_template("login.html", active_tab=active_tab, open_form=open_form)


@app.route("/authority-login", methods=["GET", "POST"])
def authority_login():
    """Dedicated login route for Authority Administrators (linked from upper-right homepage button)."""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()

        if not email or not password:
            flash("Administrator email and password are required.", "error")
            return redirect(url_for("authority_login"))

        auth_user, err_msg = auth_service.authenticate_user_credentials(email, password, required_role="authority")
        if not auth_user:
            flash(err_msg, "error")
            return redirect(url_for("authority_login"))

        sent, send_msg = auth_service.generate_and_dispatch_code(auth_user, purpose="authority_login")
        if not sent:
            flash(f"Security Notice: {send_msg}", "error")
            return redirect(url_for("authority_login"))

        session["pending_auth"] = {
            "user_id": auth_user["id"],
            "email": auth_user["email"],
            "role": "authority",
            "name": auth_user["full_name"],
            "purpose": "authority_login",
        }
        flash(f"Authority verification code sent to {auth_user['email']}.", "success")
        return redirect(url_for("verify_code"))

    return render_template("authority_login.html")


@app.route("/verify-code", methods=["GET", "POST"])
def verify_code():
    """Second-factor verification code confirmation page for Doctors and Authorities."""
    pending = session.get("pending_auth")
    if not pending:
        flash("No login attempt in progress. Please sign in first.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        purpose = pending.get("purpose")
        email = pending.get("email")

        is_valid, reason = auth_service.verify_submitted_code(email, code, purpose)
        if not is_valid:
            flash(reason, "error")
            return render_template("verify_code.html", pending=pending), 401

        role = pending["role"]
        user_id = pending["user_id"]
        user_name = pending["name"]
        session.clear()
        session.permanent = True
        session["logged_in"] = True
        session["role"] = role
        session["user_id"] = user_id
        session["user_name"] = user_name
        session["email"] = email

        auth_service.reset_failed_login(user_id, table="users")
        auth_service.log_audit_event(
            action=f"{role.upper()}_MFA_LOGIN_SUCCESS",
            user_id=user_id,
            user_role=role,
            ip_address=request.remote_addr,
            details=f"Successful 2FA login for {email}",
        )

        flash(f"Authenticated successfully. Welcome, {user_name}!", "success")
        return _redirect_for_role(role)

    return render_template("verify_code.html", pending=pending)


@app.route("/resend-code", methods=["POST"])
def resend_code():
    """Resend a new short-lived verification access code."""
    pending = session.get("pending_auth")
    if not pending:
        flash("No pending verification session.", "error")
        return redirect(url_for("login"))

    conn = get_connection()
    if conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id = %s", (pending["user_id"],))
        user = cur.fetchone()
        cur.close()
        conn.close()

        if user:
            sent, msg = auth_service.generate_and_dispatch_code(user, purpose=pending["purpose"])
            if sent:
                flash(f"A new access code has been dispatched to {user['email']}.", "success")
            else:
                flash(f"Could not send code: {msg}", "error")

    return redirect(url_for("verify_code"))


@app.route("/logout")
def logout():
    role = session.get("role")
    u_id = session.get("user_id") or session.get("patient_id")
    if u_id:
        auth_service.log_audit_event("USER_LOGOUT", user_id=u_id, user_role=role, ip_address=request.remote_addr)
    session.clear()
    flash("You have been signed out securely.", "success")
    return redirect(url_for("home"))


# ============================================================================
# DOCTOR PORTAL & SETTINGS
# ============================================================================

@app.route("/doctor-dashboard")
@role_required("doctor")
def doctor_dashboard():
    """Doctor Dashboard: Profile, registration details, verification status, authorized patients & records."""
    doctor_id = session.get("user_id")
    conn = get_connection()
    assigned_patients = []
    recent_records = []
    doctor_info = None
    latest_verification = None

    if conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id = %s AND role = 'doctor'", (doctor_id,))
        doctor_info = cur.fetchone()

        cur.execute(
            "SELECT * FROM doctor_verifications WHERE doctor_id = %s ORDER BY id DESC LIMIT 1",
            (doctor_id,),
        )
        latest_verification = cur.fetchone()

        is_verified = (
            doctor_info
            and doctor_info.get("verification_status") == "VERIFIED"
            and bool(doctor_info.get("is_approved"))
        )

        if is_verified:
            cur.execute(
                """
                SELECT p.*, dpa.assigned_date, dpa.notes AS assignment_notes
                FROM patients p
                JOIN doctor_patient_assignments dpa ON p.id = dpa.patient_id
                WHERE dpa.doctor_id = %s
                ORDER BY p.id DESC
                """,
                (doctor_id,),
            )
            assigned_patients = cur.fetchall()

            cur.execute(
                """
                SELECT mr.*, p.full_name AS patient_name
                FROM medical_records mr
                JOIN doctor_patient_assignments dpa ON mr.patient_id = dpa.patient_id
                JOIN patients p ON p.id = mr.patient_id
                WHERE dpa.doctor_id = %s
                ORDER BY mr.id DESC
                LIMIT 15
                """,
                (doctor_id,),
            )
            recent_records = cur.fetchall()

        cur.close()
        conn.close()

    if not doctor_info:
        flash("Doctor profile could not be loaded.", "error")
        return redirect(url_for("logout"))

    return render_template(
        "doctor_dashboard.html",
        doctor=doctor_info,
        latest_verification=latest_verification,
        patients=assigned_patients,
        recent_records=recent_records,
    )


@app.route("/doctor/settings", methods=["GET", "POST"])
@role_required("doctor")
def doctor_settings():
    doctor_id = session.get("user_id")
    conn = get_connection()
    if not conn:
        flash("Database error.", "error")
        return redirect(url_for("doctor_dashboard"))

    cur = conn.cursor()
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        new_password = request.form.get("new_password", "").strip()
        prefs = {
            "notify_assignments": bool(request.form.get("notify_assignments")),
            "available_consults": bool(request.form.get("available_consults")),
        }

        if new_password:
            if len(new_password) < 8:
                flash("New password must be at least 8 characters.", "error")
                cur.execute("SELECT * FROM users WHERE id = %s", (doctor_id,))
                doc = cur.fetchone()
                cur.close()
                conn.close()
                return render_template("doctor_settings.html", doctor=doc, prefs=prefs), 400
            pw_hash = generate_password_hash(new_password)
            cur.execute(
                "UPDATE users SET phone = %s, preferences_json = %s, password_hash = %s WHERE id = %s",
                (phone, json.dumps(prefs), pw_hash, doctor_id),
            )
        else:
            cur.execute(
                "UPDATE users SET phone = %s, preferences_json = %s WHERE id = %s",
                (phone, json.dumps(prefs), doctor_id),
            )
        conn.commit()
        auth_service.log_audit_event("DOCTOR_SETTINGS_UPDATED", user_id=doctor_id, user_role="doctor", ip_address=request.remote_addr)
        flash("Doctor account settings updated successfully.", "success")

    cur.execute("SELECT * FROM users WHERE id = %s", (doctor_id,))
    doc = cur.fetchone()
    cur.close()
    conn.close()

    prefs = _safe_json_loads(doc.get("preferences_json") if doc else None, {}) or {}
    return render_template("doctor_settings.html", doctor=doc, prefs=prefs)


# ============================================================================
# AUTHORITY PORTAL & VERIFICATION MANAGEMENT
# ============================================================================

@app.route("/authority-dashboard")
@role_required("authority")
def authority_dashboard():
    """Authority Portal: Doctor verification requests, certificates, user directory, and audit logs."""
    query = request.args.get("q", "").strip()
    conn = get_connection()
    patients = []
    doctors = []
    recent_audits = []
    stats = {
        "total_doctors": 0,
        "pending_doctors": 0,
        "verified_doctors": 0,
        "rejected_doctors": 0,
        "total_patients": 0,
    }

    if conn:
        cur = conn.cursor()
        if query:
            clean_q = query.upper().replace("P", "")
            cur.execute(
                """
                SELECT id, full_name, dob, age, gender, blood_group, mobile, email, aadhaar_masked, created_at
                FROM patients
                WHERE full_name LIKE %s OR mobile LIKE %s OR email LIKE %s OR id = %s
                ORDER BY id DESC
                """,
                (f"%{query}%", f"%{query}%", f"%{query}%", int(clean_q) if clean_q.isdigit() else -1),
            )
        else:
            cur.execute(
                """
                SELECT id, full_name, dob, age, gender, blood_group, mobile, email, aadhaar_masked, created_at
                FROM patients
                ORDER BY id DESC
                """
            )
        patients = cur.fetchall()

        if query:
            cur.execute(
                """
                SELECT * FROM users
                WHERE role = 'doctor' AND (full_name LIKE %s OR email LIKE %s OR license_number LIKE %s)
                ORDER BY id DESC
                """,
                (f"%{query}%", f"%{query}%", f"%{query}%"),
            )
        else:
            cur.execute("SELECT * FROM users WHERE role = 'doctor' ORDER BY id DESC")
        doctors = cur.fetchall()

        for d in doctors:
            cur.execute(
                "SELECT * FROM doctor_verifications WHERE doctor_id = %s ORDER BY id DESC LIMIT 1",
                (d["id"],),
            )
            verif = cur.fetchone()
            if verif:
                verif["comparison"] = _safe_json_loads(verif.get("comparison_json"))
            d["verification"] = verif

            st = d.get("verification_status") or ("VERIFIED" if d.get("is_approved") else "PENDING")
            stats["total_doctors"] += 1
            if st == "VERIFIED":
                stats["verified_doctors"] += 1
            elif st == "NOT VERIFIED":
                stats["rejected_doctors"] += 1
            else:
                stats["pending_doctors"] += 1

        cur.execute("SELECT COUNT(*) AS cnt FROM patients")
        stats["total_patients"] = (cur.fetchone() or {}).get("cnt", 0)

        cur.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40")
        recent_audits = cur.fetchall()

        cur.close()
        conn.close()

    return render_template(
        "authority_dashboard.html",
        patients=patients,
        doctors=doctors,
        recent_audits=recent_audits,
        stats=stats,
        query=query,
    )


@app.route("/authority/certificate/<int:doctor_id>")
@role_required("authority")
def authority_view_certificate(doctor_id):
    auth_service.log_audit_event(
        action="AUTHORITY_VIEWED_DOCTOR_CERTIFICATE",
        user_id=session.get("user_id"),
        user_role="authority",
        ip_address=request.remote_addr,
        details=f"Viewed registration certificate for Doctor ID {doctor_id}",
    )
    return _serve_doctor_certificate(doctor_id)


@app.route("/authority/verify-doctor/<int:doctor_id>", methods=["POST"])
@role_required("authority")
def authority_verify_doctor(doctor_id):
    decision = request.form.get("decision", "").strip().upper()
    if decision not in ("VERIFIED", "NOT VERIFIED"):
        flash("Invalid verification decision.", "error")
        return redirect(url_for("authority_dashboard"))

    verification_source = request.form.get("verification_source", "").strip() or "NMC / NMR / State Medical Council"
    verification_method = request.form.get("verification_method", "").strip() or "ADMIN_ASSISTED_REGISTRY_CHECK"
    verification_notes = request.form.get("verification_notes", "").strip()

    conn = get_connection()
    if not conn:
        flash("Database error.", "error")
        return redirect(url_for("authority_dashboard"))

    cur = conn.cursor()
    cur.execute("SELECT id, full_name, email, license_number, state_medical_council FROM users WHERE id = %s AND role = 'doctor'", (doctor_id,))
    doc = cur.fetchone()
    if not doc:
        cur.close()
        conn.close()
        flash("Doctor not found.", "error")
        return redirect(url_for("authority_dashboard"))

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    is_approved = decision == "VERIFIED"
    admin_id = session.get("user_id")

    cur.execute(
        "UPDATE users SET verification_status = %s, is_approved = %s WHERE id = %s",
        (decision, is_approved, doctor_id),
    )

    cur.execute(
        "SELECT id FROM doctor_verifications WHERE doctor_id = %s ORDER BY id DESC LIMIT 1",
        (doctor_id,),
    )
    verif_row = cur.fetchone()
    if verif_row:
        cur.execute(
            """
            UPDATE doctor_verifications
            SET verification_status = %s,
                verification_date = %s,
                verification_source = %s,
                verification_method = %s,
                verified_by_admin_id = %s,
                verification_notes = %s,
                updated_at = %s
            WHERE id = %s
            """,
            (
                decision, now_str, verification_source, verification_method,
                admin_id, verification_notes, now_str, verif_row["id"],
            ),
        )
    else:
        cur.execute(
            """
            INSERT INTO doctor_verifications (
                doctor_id, registration_number, state_medical_council,
                verification_status, verification_date, verification_source,
                verification_method, verified_by_admin_id, verification_notes
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                doctor_id, doc.get("license_number") or "", doc.get("state_medical_council") or "",
                decision, now_str, verification_source, verification_method, admin_id, verification_notes,
            ),
        )

    conn.commit()
    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action=f"DOCTOR_VERIFICATION_{decision.replace(' ', '_')}",
        user_id=admin_id,
        user_role="authority",
        ip_address=request.remote_addr,
        details=f"Doctor {doc.get('full_name')} (ID {doctor_id}, Reg {doc.get('license_number')}) marked {decision}. Source={verification_source}, Method={verification_method}. Notes={verification_notes}",
    )

    flash(f"Doctor {doc.get('full_name')} marked as {decision}.", "success")
    return redirect(url_for("authority_dashboard"))


@app.route("/authority/assign-doctor", methods=["POST"])
@role_required("authority")
def authority_assign_doctor():
    doctor_id = request.form.get("doctor_id", type=int)
    patient_id = request.form.get("patient_id", type=int)
    notes = request.form.get("notes", "").strip() or "Assigned by Hospital Authority"

    if not doctor_id or not patient_id:
        flash("Both a verified doctor and a registered user must be selected.", "error")
        return redirect(url_for("authority_dashboard"))

    if not auth_service.is_doctor_verified(doctor_id):
        flash("Only VERIFIED doctors can be assigned to patient records.", "error")
        return redirect(url_for("authority_dashboard"))

    conn = get_connection()
    if not conn:
        flash("Database error.", "error")
        return redirect(url_for("authority_dashboard"))

    cur = conn.cursor()
    cur.execute("SELECT id FROM doctor_patient_assignments WHERE doctor_id = %s AND patient_id = %s", (doctor_id, patient_id))
    existing = cur.fetchone()
    if existing:
        cur.execute("UPDATE doctor_patient_assignments SET notes = %s WHERE id = %s", (notes, existing["id"]))
    else:
        cur.execute(
            "INSERT INTO doctor_patient_assignments (doctor_id, patient_id, notes) VALUES (%s, %s, %s)",
            (doctor_id, patient_id, notes),
        )
    conn.commit()
    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action="DOCTOR_PATIENT_ASSIGNED",
        user_id=session.get("user_id"),
        user_role="authority",
        ip_address=request.remote_addr,
        details=f"Assigned Doctor ID {doctor_id} to Patient ID {patient_id}",
    )
    flash("Verified doctor assigned to user successfully.", "success")
    return redirect(url_for("authority_dashboard"))


@app.route("/api/onboard-authority", methods=["POST"])
@role_required("authority")
def api_onboard_authority():
    """Allows an authorized Authority officer to onboard another authority administrator."""
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    raw_password = request.form.get("password", "").strip()

    if not full_name or not email or len(raw_password) < 10:
        flash("Full name, email, and a password of at least 10 characters are required.", "error")
        return redirect(url_for("authority_dashboard"))

    conn = get_connection()
    if not conn:
        flash("Database error.", "error")
        return redirect(url_for("authority_dashboard"))

    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = %s", (email,))
    if cur.fetchone():
        cur.close()
        conn.close()
        flash("An account with this email already exists.", "error")
        return redirect(url_for("authority_dashboard"))

    pw_hash = generate_password_hash(raw_password)
    cur.execute(
        """
        INSERT INTO users (username, email, password_hash, role, full_name, is_approved, is_active, verification_status)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (email.split("@")[0], email, pw_hash, "authority", full_name, True, True, "VERIFIED"),
    )
    conn.commit()
    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action="NEW_AUTHORITY_OFFICER_ONBOARDED",
        user_id=session.get("user_id"),
        user_role="authority",
        ip_address=request.remote_addr,
        details=f"Onboarded authority officer: {full_name} ({email})",
    )
    flash(f"Authority account created for {full_name} ({email}).", "success")
    return redirect(url_for("authority_dashboard"))


# ============================================================================
# USER (PATIENT) DASHBOARD & CLINICAL PORTAL
# ============================================================================

@app.route("/dashboard")
@role_required("patient")
def dashboard():
    """User Dashboard: Displays strictly the 4 main user sections."""
    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    if not patient:
        flash("User profile could not be loaded.", "error")
        return redirect(url_for("logout"))

    conn = get_connection()
    counts = {"records": 0, "family": 0, "genetic": 0}
    if conn:
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) as cnt FROM medical_records WHERE patient_id = %s", (patient_id,))
            counts["records"] = cur.fetchone().get("cnt", 0)

            cur.execute("SELECT COUNT(*) as cnt FROM family_history WHERE patient_id = %s", (patient_id,))
            counts["family"] = cur.fetchone().get("cnt", 0)

            cur.execute("SELECT COUNT(*) as cnt FROM genetic_history WHERE patient_id = %s", (patient_id,))
            counts["genetic"] = cur.fetchone().get("cnt", 0)

            cur.close()
            conn.close()
        except Exception as e:
            print(f"[!] Error fetching dashboard counts: {e}")
            try:
                conn.close()
            except Exception:
                pass

    return render_template("dashboard.html", patient=patient, counts=counts)


@app.route("/health-profile")
@app.route("/health-profile/<int:patient_id>")
@login_required
def health_profile(patient_id=None):
    """View Health Profile: Protected by strict IDOR & verification checks."""
    if patient_id is None:
        patient_id = session.get("patient_id")
        if not patient_id:
            flash("Patient ID not specified.", "error")
            return _redirect_for_role(session.get("role"))

    is_allowed, err_resp = verify_patient_access(patient_id)
    if not is_allowed:
        return err_resp

    patient = get_patient_by_id(patient_id)
    if not patient:
        abort(404)

    qr_base64 = generate_qr_base64(patient)
    message = request.args.get("msg")
    return render_template("health_profile.html", patient=patient, qr_base64=qr_base64, message=message)


@app.route("/update-health-profile", methods=["POST"])
@login_required
def update_health_profile():
    patient_id = request.form.get("patient_id", type=int)
    if not patient_id:
        return redirect(url_for("dashboard"))

    is_allowed, err_resp = verify_patient_access(patient_id)
    if not is_allowed:
        return err_resp

    full_name = request.form.get("full_name", "").strip()
    age = request.form.get("age", type=int)
    blood_group = request.form.get("blood_group", "").strip()
    mobile = request.form.get("mobile", "").strip()
    email = request.form.get("email", "").strip()
    address = request.form.get("address", "").strip()
    allergies = request.form.get("allergies", "").strip()
    existing_conditions = request.form.get("existing_conditions", "").strip()
    current_medications = request.form.get("current_medications", "").strip()
    emergency_name = request.form.get("emergency_name", "").strip()
    emergency_relationship = request.form.get("emergency_relationship", "").strip()
    emergency_number = request.form.get("emergency_number", "").strip()

    conn = get_connection()
    if conn:
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE patients SET
                full_name = %s,
                age = %s,
                blood_group = %s,
                mobile = %s,
                email = %s,
                address = %s,
                allergies = %s,
                existing_conditions = %s,
                current_medications = %s,
                emergency_name = %s,
                emergency_relationship = %s,
                emergency_number = %s
            WHERE id = %s
            """,
            (
                full_name, age, blood_group, mobile, email, address,
                allergies, existing_conditions, current_medications,
                emergency_name, emergency_relationship, emergency_number,
                patient_id,
            ),
        )
        conn.commit()
        cur.close()
        conn.close()

    auth_service.log_audit_event(
        "PATIENT_PROFILE_UPDATED",
        user_id=session.get("user_id") or session.get("patient_id"),
        user_role=session.get("role"),
        ip_address=request.remote_addr,
        details=f"Updated profile for patient #{patient_id}",
    )
    return redirect(url_for("health_profile", patient_id=patient_id, msg="Health Profile updated successfully!"))


@app.route("/card")
@app.route("/card/<int:patient_id>")
@login_required
def view_medical_card(patient_id=None):
    if patient_id is None:
        patient_id = session.get("patient_id")
        if not patient_id:
            flash("Patient ID not found.", "error")
            return _redirect_for_role(session.get("role"))

    is_allowed, err_resp = verify_patient_access(patient_id)
    if not is_allowed:
        return err_resp

    patient = get_patient_by_id(patient_id)
    if not patient:
        abort(404)

    qr_b64 = generate_qr_base64(patient)
    return render_template("medical_id_card.html", patient=patient, qr_base64=qr_b64)


@app.route("/qr/<int:patient_id>")
@login_required
def download_qr(patient_id):
    """Direct PNG image download of the patient's Emergency Health QR code (Protected)."""
    is_allowed, err_resp = verify_patient_access(patient_id)
    if not is_allowed:
        return err_resp

    patient = get_patient_by_id(patient_id)
    if not patient:
        abort(404)

    patient_id_formatted = f"P{int(patient['id']):05d}"
    base_url = get_base_url()
    qr_data = (
        f"MEDICARE SECURE HEALTH ID\n"
        f"ID: {patient_id_formatted}\n"
        f"Name: {patient.get('full_name')}\n"
        f"Blood: {patient.get('blood_group')}\n"
        f"Allergies: {patient.get('allergies')}\n"
        f"Emergency: {patient.get('emergency_name')} ({patient.get('emergency_number')})\n"
        f"Profile: {base_url}/health-profile/{patient_id}"
    )

    qr = qrcode.QRCode(box_size=10, border=3)
    qr.add_data(qr_data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#245682", back_color="white")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="image/png",
        as_attachment=request.args.get("download") == "1",
        download_name=f"Medicare_QR_{patient_id_formatted}.png",
    )


# ------------------- FAMILY MEDICAL HISTORY -------------------

@app.route("/family-history", methods=["GET", "POST"])
@role_required("patient")
def family_history():
    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    conn = get_connection()
    if request.method == "POST":
        relative_name = request.form.get("relative_name", "").strip()
        relationship = request.form.get("relationship", "").strip()
        condition_name = request.form.get("condition_name", "").strip()
        age_at_diagnosis = request.form.get("age_at_diagnosis", type=int)
        is_living = request.form.get("is_living", "Yes")
        notes = request.form.get("notes", "").strip()

        if conn and relative_name and relationship and condition_name:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO family_history (patient_id, relative_name, relationship, condition_name, age_at_diagnosis, is_living, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (patient_id, relative_name, relationship, condition_name, age_at_diagnosis, is_living, notes),
            )
            conn.commit()
            cur.close()
            flash("Family medical history record saved.", "success")

    history = []
    if conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM family_history WHERE patient_id = %s ORDER BY id DESC", (patient_id,))
        history = cur.fetchall()
        cur.close()
        conn.close()

    return render_template("family_history.html", patient=patient, history=history)


# ------------------- GENETIC & HEREDITARY HISTORY -------------------

@app.route("/genetic-history", methods=["GET", "POST"])
@role_required("patient")
def genetic_history():
    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    conn = get_connection()
    if request.method == "POST":
        condition_title = request.form.get("condition_title", "").strip()
        inheritance_pattern = request.form.get("inheritance_pattern", "").strip()
        affected_relatives = request.form.get("affected_relatives", "").strip()
        carrier_status = request.form.get("carrier_status", "").strip()
        risk_level = request.form.get("risk_level", "Moderate")
        notes = request.form.get("notes", "").strip()

        if conn and condition_title:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO genetic_history (patient_id, condition_title, inheritance_pattern, affected_relatives, carrier_status, risk_level, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (patient_id, condition_title, inheritance_pattern, affected_relatives, carrier_status, risk_level, notes),
            )
            conn.commit()
            cur.close()
            flash("Genetic marker saved.", "success")

    genetics = []
    if conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM genetic_history WHERE patient_id = %s ORDER BY id DESC", (patient_id,))
        genetics = cur.fetchall()
        cur.close()
        conn.close()

    return render_template("genetic_history.html", patient=patient, genetics=genetics)


# ------------------- MEDICAL RECORDS -------------------

@app.route("/medical-records", methods=["GET", "POST"])
@login_required
def medical_records():
    target_p_id = request.args.get("patient_id", type=int) or session.get("patient_id")
    if not target_p_id:
        flash("Patient not specified.", "error")
        return _redirect_for_role(session.get("role"))

    is_allowed, err_resp = verify_patient_access(target_p_id)
    if not is_allowed:
        return err_resp

    patient = get_patient_by_id(target_p_id)
    conn = get_connection()
    if request.method == "POST":
        record_type = request.form.get("record_type", "").strip()
        title = request.form.get("title", "").strip()
        doctor_name = request.form.get("doctor_name", "").strip()
        hospital_name = request.form.get("hospital_name", "").strip()
        record_date = request.form.get("record_date", "").strip()
        description = request.form.get("description", "").strip()
        attachment_name = request.form.get("attachment_name", "").strip() or "Medical_Report.pdf"

        if conn and record_type and title:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO medical_records (patient_id, record_type, title, doctor_name, hospital_name, record_date, description, attachment_name)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (target_p_id, record_type, title, doctor_name, hospital_name, record_date, description, attachment_name),
            )
            conn.commit()
            cur.close()
            flash("Medical record saved successfully.", "success")

    records = []
    if conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM medical_records WHERE patient_id = %s ORDER BY id DESC", (target_p_id,))
        records = cur.fetchall()
        cur.close()
        conn.close()

    return render_template("medical_records.html", patient=patient, records=records)


# ------------------- SETTINGS & PREFERENCES -------------------

@app.route("/settings", methods=["GET", "POST"])
@role_required("patient")
def settings():
    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    if not patient:
        return redirect(url_for("logout"))

    if request.method == "POST":
        prefs = {
            "qr_public": bool(request.form.get("qr_public")),
            "sms_alert": bool(request.form.get("sms_alert")),
            "allergy_highlight": bool(request.form.get("allergy_highlight")),
            "vitals_reminder": bool(request.form.get("vitals_reminder")),
        }
        raw_aadhaar = request.form.get("aadhaar", "").strip()
        new_pw = request.form.get("new_password", "").strip()

        ok_aad, aad_data, aad_err = security_utils.prepare_aadhaar_storage(raw_aadhaar)
        if not ok_aad:
            flash(aad_err, "error")
            return render_template("settings.html", patient=patient, prefs=prefs), 400

        if new_pw and len(new_pw) < 6:
            flash("New password must be at least 6 characters long.", "error")
            return render_template("settings.html", patient=patient, prefs=prefs), 400

        conn = get_connection()
        if conn:
            cur = conn.cursor()
            if aad_data["aadhaar_hmac"]:
                cur.execute(
                    "SELECT id FROM patients WHERE aadhaar_hmac = %s AND id <> %s",
                    (aad_data["aadhaar_hmac"], patient_id),
                )
                if cur.fetchone():
                    cur.close()
                    conn.close()
                    flash("This Aadhaar number is already associated with another account.", "error")
                    return render_template("settings.html", patient=patient, prefs=prefs), 409

            update_cols = ["preferences_json = %s"]
            update_vals = [json.dumps(prefs)]

            if aad_data["aadhaar_hmac"]:
                update_cols.extend(["aadhaar_hmac = %s", "aadhaar_encrypted = %s", "aadhaar_masked = %s"])
                update_vals.extend([aad_data["aadhaar_hmac"], aad_data["aadhaar_encrypted"], aad_data["aadhaar_masked"]])

            if new_pw:
                update_cols.append("password_hash = %s")
                update_vals.append(generate_password_hash(new_pw))

            update_vals.append(patient_id)
            cur.execute(f"UPDATE patients SET {', '.join(update_cols)} WHERE id = %s", tuple(update_vals))
            conn.commit()
            cur.close()
            conn.close()

        auth_service.log_audit_event("PATIENT_SETTINGS_UPDATED", user_id=patient_id, user_role="patient", ip_address=request.remote_addr)
        flash("Settings & preferences saved successfully.", "success")
        patient = get_patient_by_id(patient_id)

    prefs = _safe_json_loads(patient.get("preferences_json"), {}) or {}
    return render_template("settings.html", patient=patient, prefs=prefs)


# ------------------- USER REGISTRATION (18+ ENFORCED, OPTIONAL PROTECTED AADHAAR) -------------------

@app.route("/registration")
def registration():
    return render_template("Registration.html", max_adult_dob=_max_adult_dob_str())


@app.route("/register", methods=["POST"])
def register():
    full_name = request.form.get("full_name", "").strip()
    raw_password = request.form.get("password", "").strip()
    confirm_password = request.form.get("confirm_password", "").strip()

    dob = request.form.get("dob", "").strip()
    gender = request.form.get("gender", "").strip()
    blood_group = request.form.get("blood_group", "").strip()
    marital_status = request.form.get("marital_status", "").strip()
    occupation = request.form.get("occupation", "").strip()

    mobile = request.form.get("mobile", "").strip()
    alternate_mobile = request.form.get("alternate_mobile", "").strip()
    email = request.form.get("email", "").strip().lower() or None
    address = request.form.get("address", "").strip()
    city = request.form.get("city", "").strip()
    state = request.form.get("state", "").strip()
    pin_code = request.form.get("pin_code", "").strip()

    emergency_name = request.form.get("emergency_name", "").strip()
    emergency_relationship = request.form.get("emergency_relationship", "").strip()
    emergency_number = request.form.get("emergency_number", "").strip()

    allergies = request.form.get("allergies", "").strip()
    existing_conditions = request.form.get("existing_conditions", "").strip()
    current_medications = request.form.get("current_medications", "").strip()
    raw_aadhaar = request.form.get("aadhaar", "").strip()

    def _fail(msg, code=400):
        flash(msg, "error")
        return render_template("Registration.html", max_adult_dob=_max_adult_dob_str()), code

    if not full_name or not dob or not gender or not mobile or not address or not emergency_name or not emergency_relationship or not emergency_number:
        return _fail("Please fill in all required personal, contact, and emergency fields.")

    if len(raw_password) < 6:
        return _fail("Password must be at least 6 characters long.")
    if confirm_password and raw_password != confirm_password:
        return _fail("Passwords do not match.")

    # Backend Age >= 18 verification (never trust client JS alone)
    ok_age, calculated_age, age_err = security_utils.validate_adult_dob(dob, min_age=18)
    if not ok_age:
        auth_service.log_audit_event(
            action="UNDERAGE_REGISTRATION_BLOCKED",
            user_role="patient",
            ip_address=request.remote_addr,
            details=f"Blocked user registration for DOB={dob} (calculated_age={calculated_age})",
        )
        return _fail(age_err, 400)

    # Optional Aadhaar validation & protection (never plaintext)
    ok_aad, aad_data, aad_err = security_utils.prepare_aadhaar_storage(raw_aadhaar)
    if not ok_aad:
        return _fail(aad_err, 400)

    conn = get_connection()
    if conn is None:
        return _fail("Database connection failed.", 500)

    cur = conn.cursor()

    if email:
        cur.execute("SELECT id FROM patients WHERE LOWER(email) = %s", (email,))
        if cur.fetchone():
            cur.close()
            conn.close()
            return _fail("An account with this email address already exists. Please log in.", 409)

    cur.execute("SELECT id FROM patients WHERE mobile = %s", (mobile,))
    if cur.fetchone():
        cur.close()
        conn.close()
        return _fail("An account with this mobile number already exists. Please log in.", 409)

    if aad_data["aadhaar_hmac"]:
        cur.execute("SELECT id FROM patients WHERE aadhaar_hmac = %s", (aad_data["aadhaar_hmac"],))
        if cur.fetchone():
            cur.close()
            conn.close()
            return _fail("This Aadhaar number is already linked to an existing account.", 409)

    password_hash = generate_password_hash(raw_password)
    query = """
        INSERT INTO patients (
            full_name, password_hash, dob, age, gender, blood_group, marital_status, occupation,
            mobile, alternate_mobile, email, address, city, state, pin_code,
            emergency_name, emergency_relationship, emergency_number,
            allergies, existing_conditions, current_medications,
            aadhaar_hmac, aadhaar_encrypted, aadhaar_masked
        )
        VALUES (
            %s, %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s,
            %s, %s, %s
        )
    """
    values = (
        full_name, password_hash, dob, calculated_age, gender, blood_group, marital_status, occupation,
        mobile, alternate_mobile, email, address, city, state, pin_code,
        emergency_name, emergency_relationship, emergency_number,
        allergies, existing_conditions, current_medications,
        aad_data["aadhaar_hmac"], aad_data["aadhaar_encrypted"], aad_data["aadhaar_masked"],
    )

    try:
        cur.execute(query, values)
        conn.commit()
        patient_id = cur.lastrowid
        cur.close()
        conn.close()

        session.clear()
        session.permanent = True
        session["logged_in"] = True
        session["role"] = "patient"
        session["patient_id"] = patient_id
        session["user_name"] = full_name
        session["email"] = email

        auth_service.log_audit_event(
            "PATIENT_REGISTERED",
            user_id=patient_id,
            user_role="patient",
            ip_address=request.remote_addr,
            details=f"Registered user {full_name} (age={calculated_age}, aadhaar_provided={bool(aad_data['aadhaar_hmac'])})",
        )
        flash(f"Account created successfully for {full_name}!", "success")
        return redirect(url_for("dashboard"))
    except Exception as e:
        conn.rollback()
        cur.close()
        conn.close()
        return _fail(f"Registration error: {e}", 500)


# ------------------- AI HEALTH ASSISTANT -------------------

@app.route("/ai-assistant")
@role_required("patient")
def ai_assistant_view():
    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    return render_template("ai_assistant.html", patient=patient)


@app.route("/api/ai-chat", methods=["POST"])
@role_required("patient")
def api_ai_chat():
    data = request.get_json(silent=True) or {}
    query = data.get("query", "").strip()
    if not query:
        return jsonify({"reply": "Please describe your question or symptom.", "level": "empty", "suggestions": []})

    patient_id = session.get("patient_id")
    patient = get_patient_by_id(patient_id)
    result = ai_assistant.analyze(query, patient)
    return jsonify(result)


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(401)
def unauthorized_access(e):
    return render_template("404.html", error_message="Authentication Required: Please sign in with valid credentials."), 401


@app.errorhandler(403)
def forbidden_access(e):
    return render_template("404.html", error_message="Access Forbidden: You do not have authorization to access this resource."), 403


@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(e):
    trace = traceback.format_exc()
    print("\n" + "=" * 60)
    print("[500 SERVER ERROR DETAILS]:")
    print(trace)
    print("=" * 60 + "\n")
    return render_template("500.html", error_details=str(e), traceback_str=trace), 500


# ------------------- HEALTH CHECK & ENTRY POINT -------------------

@app.route("/healthz")
@app.route("/test-db")
def healthz():
    conn = get_connection()
    if conn:
        conn.close()
        return jsonify({"status": "healthy", "database": "connected"}), 200
    return jsonify({"status": "unhealthy", "database": "disconnected"}), 500


def open_browser():
    webbrowser.open_new("http://127.0.0.1:5000/")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    debug_mode = os.environ.get("FLASK_ENV") != "production"

    if debug_mode and not os.environ.get("WERKZEUG_RUN_MAIN"):
        threading.Timer(1.2, open_browser).start()

    app.run(host=host, port=port, debug=debug_mode)
