-- ==============================================================
-- MEDICARE HEALTHCARE MANAGEMENT SYSTEM - POSTGRESQL PRODUCTION DATABASE
-- Database Engine: PostgreSQL 14 / 15 / 16 (Render, Neon, Supabase, AWS RDS)
-- ==============================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Patients Table (Demographics, Medical Records, Emergency Profiles)
CREATE TABLE IF NOT EXISTS patients (
    id SERIAL PRIMARY KEY,
    full_name VARCHAR(150) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    dob DATE NULL,
    age INT NULL,
    gender VARCHAR(20) NULL,
    blood_group VARCHAR(10) NULL,
    marital_status VARCHAR(30) NULL,
    occupation VARCHAR(100) NULL,
    mobile VARCHAR(25) NOT NULL,
    alternate_mobile VARCHAR(25) NULL,
    email VARCHAR(120) NULL,
    address TEXT NULL,
    city VARCHAR(80) NULL,
    state VARCHAR(80) NULL,
    pin_code VARCHAR(20) NULL,
    emergency_name VARCHAR(150) NULL,
    emergency_relationship VARCHAR(50) NULL,
    emergency_number VARCHAR(25) NULL,
    allergies TEXT NULL,
    existing_conditions TEXT NULL,
    current_medications TEXT NULL,
    aadhaar_hmac VARCHAR(64) NULL,
    aadhaar_encrypted TEXT NULL,
    aadhaar_masked VARCHAR(20) NULL,
    preferences_json TEXT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_patients_mobile ON patients(mobile);
CREATE INDEX IF NOT EXISTS idx_patients_email ON patients(email);
CREATE UNIQUE INDEX IF NOT EXISTS uq_patients_aadhaar_hmac ON patients(aadhaar_hmac) WHERE aadhaar_hmac IS NOT NULL AND aadhaar_hmac <> '';

-- 2. Users Table (Role-based Accounts: Doctor, Authority, Admin)
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(150) UNIQUE NOT NULL,
    username VARCHAR(80) UNIQUE NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) NOT NULL CHECK (role IN ('doctor', 'authority', 'patient', 'admin')),
    full_name VARCHAR(150) NOT NULL,
    phone VARCHAR(30) NULL,
    dob DATE NULL,
    specialization VARCHAR(120) NULL,
    license_number VARCHAR(80) NULL,
    state_medical_council VARCHAR(150) NULL,
    state VARCHAR(80) NULL,
    medical_qualification VARCHAR(150) NULL,
    university_name VARCHAR(200) NULL,
    year_of_passing INT NULL,
    verification_status VARCHAR(30) NOT NULL DEFAULT 'PENDING' CHECK (verification_status IN ('PENDING', 'VERIFIED', 'NOT VERIFIED')),
    preferences_json TEXT NULL,
    is_approved BOOLEAN NOT NULL DEFAULT TRUE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_doctor_license ON users(UPPER(TRIM(license_number))) WHERE role = 'doctor' AND license_number IS NOT NULL AND TRIM(license_number) <> '';

-- 3. Verification Codes Table (MFA Short-Lived One-Time Codes)
CREATE TABLE IF NOT EXISTS verification_codes (
    id SERIAL PRIMARY KEY,
    user_id INT NULL REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(150) NOT NULL,
    code_hash VARCHAR(255) NOT NULL,
    purpose VARCHAR(50) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    is_used BOOLEAN NOT NULL DEFAULT FALSE,
    attempts INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_codes_email_purpose ON verification_codes(email, purpose, is_used);

-- 4. Doctor-Patient Assignments (IDOR Scoping)
CREATE TABLE IF NOT EXISTS doctor_patient_assignments (
    id SERIAL PRIMARY KEY,
    doctor_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    patient_id INT NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
    assigned_date TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    notes TEXT NULL,
    CONSTRAINT uq_doctor_patient UNIQUE (doctor_id, patient_id)
);

CREATE INDEX IF NOT EXISTS idx_dpa_doctor ON doctor_patient_assignments(doctor_id);
CREATE INDEX IF NOT EXISTS idx_dpa_patient ON doctor_patient_assignments(patient_id);

-- 5. Security Audit Logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INT NULL,
    user_role VARCHAR(40) NULL,
    action VARCHAR(120) NOT NULL,
    ip_address VARCHAR(45) NULL,
    details TEXT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(created_at DESC);

-- 6. Medical Records & Prescriptions
CREATE TABLE IF NOT EXISTS medical_records (
    id SERIAL PRIMARY KEY,
    patient_id INT NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
    record_type VARCHAR(80) NOT NULL,
    title VARCHAR(200) NOT NULL,
    doctor_name VARCHAR(150) NULL,
    hospital_name VARCHAR(200) NULL,
    record_date DATE NULL,
    description TEXT NULL,
    attachment_name VARCHAR(255) DEFAULT 'Medical_Report.pdf',
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_rec_patient ON medical_records(patient_id);

-- 7. Family Medical History
CREATE TABLE IF NOT EXISTS family_history (
    id SERIAL PRIMARY KEY,
    patient_id INT NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
    relative_name VARCHAR(150) NOT NULL,
    relationship VARCHAR(50) NOT NULL,
    condition_name VARCHAR(200) NOT NULL,
    age_at_diagnosis INT NULL,
    is_living VARCHAR(10) DEFAULT 'Yes',
    notes TEXT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_fam_patient ON family_history(patient_id);

-- 8. Genetic & Hereditary History
CREATE TABLE IF NOT EXISTS genetic_history (
    id SERIAL PRIMARY KEY,
    patient_id INT NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
    condition_title VARCHAR(200) NOT NULL,
    inheritance_pattern VARCHAR(100) NULL,
    affected_relatives TEXT NULL,
    carrier_status VARCHAR(50) NULL,
    risk_level VARCHAR(30) DEFAULT 'Moderate',
    notes TEXT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_gen_patient ON genetic_history(patient_id);

-- 9. Doctor Verification Records (OCR Extraction, Registry Checks & Admin Decisions)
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
    verification_status VARCHAR(30) NOT NULL DEFAULT 'PENDING' CHECK (verification_status IN ('PENDING', 'VERIFIED', 'NOT VERIFIED')),
    verification_date TIMESTAMPTZ NULL,
    verification_source VARCHAR(150) NULL,
    verification_method VARCHAR(100) NULL,
    verified_by_admin_id INT NULL REFERENCES users(id) ON DELETE SET NULL,
    verification_notes TEXT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_doc_verif_doctor ON doctor_verifications(doctor_id);
CREATE INDEX IF NOT EXISTS idx_doc_verif_status ON doctor_verifications(verification_status);

-- ==============================================================
-- AUTHORITY ACCOUNT PROVISIONING
-- Do not embed default admin passwords in schema files.
-- Use `python create_admin.py` or set MEDICARE_ADMIN_EMAIL / MEDICARE_ADMIN_PASSWORD.
-- ==============================================================
