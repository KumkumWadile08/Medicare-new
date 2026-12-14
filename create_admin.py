"""
Secure CLI tool to provision an Authority Administrator account in MEDICARE.
Usage:
    python create_admin.py --email admin@hospital.org --name "Chief Medical Officer"
    (Prompts securely for password via getpass, or reads MEDICARE_ADMIN_PASSWORD if set)
"""

import argparse
import getpass
import os
import sys
from werkzeug.security import generate_password_hash

from db import get_connection, init_db
import auth_service


def create_authority_user(email, full_name, password):
    email = email.strip().lower()
    full_name = full_name.strip()

    if not email or "@" not in email:
        raise ValueError("A valid administrator email address is required.")
    if not full_name:
        raise ValueError("Administrator full name is required.")
    if not password or len(password) < 10:
        raise ValueError("Administrator password must be at least 10 characters long.")

    init_db()
    conn = get_connection()
    if not conn:
        raise RuntimeError("Database connection failed.")

    cur = conn.cursor()
    cur.execute("SELECT id, role FROM users WHERE email = %s", (email,))
    existing = cur.fetchone()
    if existing:
        cur.close()
        conn.close()
        raise ValueError(f"An account with email '{email}' already exists (role={existing.get('role')}).")

    pw_hash = generate_password_hash(password)
    username = email.split("@")[0]
    cur.execute(
        """
        INSERT INTO users (
            username, email, password_hash, role, full_name,
            is_approved, is_active, verification_status
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (username, email, pw_hash, "authority", full_name, True, True, "VERIFIED"),
    )
    conn.commit()
    new_id = cur.lastrowid
    cur.close()
    conn.close()

    auth_service.log_audit_event(
        action="AUTHORITY_PROVISIONED_CLI",
        user_id=new_id,
        user_role="authority",
        details=f"Provisioned authority administrator {full_name} ({email}) via CLI",
    )
    return new_id


def main():
    parser = argparse.ArgumentParser(description="Create a MEDICARE Authority Administrator account")
    parser.add_argument("--email", help="Administrator email address")
    parser.add_argument("--name", help="Administrator full name")
    args = parser.parse_args()

    email = args.email or input("Authority Email: ").strip()
    full_name = args.name or input("Full Name: ").strip()
    password = os.environ.get("MEDICARE_ADMIN_PASSWORD") or getpass.getpass("Password (min 10 chars): ")
    if not os.environ.get("MEDICARE_ADMIN_PASSWORD"):
        confirm = getpass.getpass("Confirm Password: ")
        if password != confirm:
            print("[!] Passwords do not match.", file=sys.stderr)
            sys.exit(1)

    try:
        uid = create_authority_user(email, full_name, password)
        print(f"[+] Authority administrator created successfully (User ID: {uid}).")
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
