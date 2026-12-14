"""
MEDICARE Non-Destructive Database Migration Script
Safely upgrades existing SQLite and PostgreSQL schemas without deleting existing tables or user data.
Can be run directly (`python migrations.py`) or automatically via `db.init_db()`.
"""

from db import get_connection


def _is_sqlite(conn):
    return conn.__class__.__name__ == "SQLiteConnectionWrapper"


def _get_existing_columns(cur, table_name, is_sqlite):
    if is_sqlite:
        cur.execute(f"PRAGMA table_info({table_name})")
        rows = cur.fetchall()
        return {row["name"] for row in rows}
    else:
        cur.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = %s
            """,
            (table_name,),
        )
        rows = cur.fetchall()
        return {row["column_name"] for row in rows}


def _add_column_if_missing(cur, table_name, col_name, col_def, existing_cols):
    if col_name not in existing_cols:
        cur.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}")
        existing_cols.add(col_name)


def run_migrations(conn=None):
    """Apply all non-destructive schema upgrades and constraints."""
    close_when_done = False
    if conn is None:
        conn = get_connection()
        close_when_done = True

    if not conn:
        raise RuntimeError("Database connection unavailable during migration.")

    is_sqlite = _is_sqlite(conn)
    cur = conn.cursor()

    # 1. Extend `users` table with full Doctor Registration & Verification fields
    user_cols = _get_existing_columns(cur, "users", is_sqlite)
    user_additions = [
        ("phone", "VARCHAR(30) NULL"),
        ("dob", "VARCHAR(25) NULL" if is_sqlite else "DATE NULL"),
        ("state_medical_council", "VARCHAR(150) NULL"),
        ("state", "VARCHAR(80) NULL"),
        ("medical_qualification", "VARCHAR(150) NULL"),
        ("university_name", "VARCHAR(200) NULL"),
        ("year_of_passing", "INT NULL"),
        ("verification_status", "VARCHAR(30) NOT NULL DEFAULT 'PENDING'"),
        ("preferences_json", "TEXT NULL"),
    ]
    for col_name, col_def in user_additions:
        _add_column_if_missing(cur, "users", col_name, col_def, user_cols)

    # Backfill existing approved doctors to VERIFIED if still PENDING without verification row
    cur.execute(
        """
        UPDATE users
        SET verification_status = 'VERIFIED'
        WHERE role = 'doctor' AND is_approved = 1 AND (verification_status IS NULL OR verification_status = 'PENDING')
        """
        if is_sqlite
        else """
        UPDATE users
        SET verification_status = 'VERIFIED'
        WHERE role = 'doctor' AND is_approved = TRUE AND (verification_status IS NULL OR verification_status = 'PENDING')
        """
    )

    # Prevent duplicate doctor registration numbers (ignoring NULL/empty)
    try:
        if is_sqlite:
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_users_doctor_license
                ON users(UPPER(TRIM(license_number)))
                WHERE role = 'doctor' AND license_number IS NOT NULL AND TRIM(license_number) <> ''
                """
            )
        else:
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_users_doctor_license
                ON users (UPPER(TRIM(license_number)))
                WHERE role = 'doctor' AND license_number IS NOT NULL AND TRIM(license_number) <> ''
                """
            )
    except Exception as idx_err:
        print(f"[!] Migration notice (doctor license unique index): {idx_err}")

    # 2. Extend `patients` table with protected optional Aadhaar & preferences
    patient_cols = _get_existing_columns(cur, "patients", is_sqlite)
    patient_additions = [
        ("aadhaar_hmac", "VARCHAR(64) NULL"),
        ("aadhaar_encrypted", "TEXT NULL"),
        ("aadhaar_masked", "VARCHAR(20) NULL"),
        ("preferences_json", "TEXT NULL"),
    ]
    for col_name, col_def in patient_additions:
        _add_column_if_missing(cur, "patients", col_name, col_def, patient_cols)

    try:
        if is_sqlite:
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_patients_aadhaar_hmac
                ON patients(aadhaar_hmac)
                WHERE aadhaar_hmac IS NOT NULL AND aadhaar_hmac <> ''
                """
            )
        else:
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_patients_aadhaar_hmac
                ON patients (aadhaar_hmac)
                WHERE aadhaar_hmac IS NOT NULL AND aadhaar_hmac <> ''
                """
            )
    except Exception as idx_err:
        print(f"[!] Migration notice (patient aadhaar index): {idx_err}")

    # 3. Create `doctor_verifications` table for OCR, Official Registry & Admin Audit
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS doctor_verifications (
            id SERIAL PRIMARY KEY,
            doctor_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            registration_number VARCHAR(100) NOT NULL,
            state_medical_council VARCHAR(150) NOT NULL,
            certificate_path VARCHAR(500) NULL,
            certificate_original_name VARCHAR(255) NULL,
            certificate_mime VARCHAR(100) NULL,
            certificate_sha256 VARCHAR(64) NULL,
            ocr_engine VARCHAR(80) NULL,
            ocr_raw_text TEXT NULL,
            ocr_extracted_json TEXT NULL,
            comparison_json TEXT NULL,
            official_check_status VARCHAR(80) NULL,
            official_check_details TEXT NULL,
            verification_status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
            verification_date TIMESTAMP NULL,
            verification_source VARCHAR(150) NULL,
            verification_method VARCHAR(100) NULL,
            verified_by_admin_id INT NULL REFERENCES users(id) ON DELETE SET NULL,
            verification_notes TEXT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    try:
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_doc_verif_doctor ON doctor_verifications(doctor_id);"
        )
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_doc_verif_status ON doctor_verifications(verification_status);"
        )
    except Exception:
        pass

    conn.commit()
    cur.close()
    if close_when_done:
        conn.close()


if __name__ == "__main__":
    run_migrations()
    print("[+] MEDICARE database migrations applied successfully.")
