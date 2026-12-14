"""
MEDICARE Doctor Credential Verification Engine
Handles:
- Secure certificate upload validation & storage (outside web root)
- Real OCR text extraction (Windows WinRT OCR / pytesseract / PDF stream extraction)
- OCR vs. submitted form field comparison
- Official NMC / NMR / State Medical Council registry integration + admin-assisted fallback
"""

import hashlib
import io
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
import uuid
import zlib
from datetime import datetime, timezone
from PIL import Image
from werkzeug.utils import secure_filename


ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "pdf"}
MAX_CERTIFICATE_BYTES = 5 * 1024 * 1024  # 5 MB

INDIAN_MEDICAL_COUNCILS = [
    "National Medical Commission (NMC)",
    "Andhra Pradesh Medical Council",
    "Arunachal Pradesh Medical Council",
    "Assam Council of Medical Registration",
    "Bihar Council of Medical Registration",
    "Chhattisgarh Medical Council",
    "Delhi Medical Council",
    "Goa Medical Council",
    "Gujarat Medical Council",
    "Haryana Medical Council",
    "Himachal Pradesh Medical Council",
    "Jammu & Kashmir Medical Council",
    "Jharkhand Medical Council",
    "Karnataka Medical Council",
    "Travancore-Cochin Medical Council (Kerala)",
    "Madhya Pradesh Medical Council",
    "Maharashtra Medical Council",
    "Manipur Medical Council",
    "Mizoram Medical Council",
    "Nagaland Medical Council",
    "Odisha Council of Medical Registration",
    "Punjab Medical Council",
    "Rajasthan Medical Council",
    "Sikkim Medical Council",
    "Tamil Nadu Medical Council",
    "Telangana State Medical Council",
    "Tripura State Medical Council",
    "Uttar Pradesh Medical Council",
    "Uttarakhand Medical Council",
    "West Bengal Medical Council",
]

INDIAN_STATES = [
    "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar", "Chhattisgarh",
    "Delhi", "Goa", "Gujarat", "Haryana", "Himachal Pradesh", "Jammu & Kashmir",
    "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh", "Maharashtra",
    "Manipur", "Meghalaya", "Mizoram", "Nagaland", "Odisha", "Punjab",
    "Rajasthan", "Sikkim", "Tamil Nadu", "Telangana", "Tripura",
    "Uttar Pradesh", "Uttarakhand", "West Bengal", "Chandigarh", "Puducherry",
]

MEDICAL_QUALIFICATIONS = [
    "MBBS", "MD", "MS", "DM", "MCh", "DNB", "BDS", "MDS", "BAMS", "BHMS", "BUMS", "Diploma",
]

SPECIALIZATIONS = [
    "General Medicine", "Cardiology", "Pediatrics", "Orthopedics",
    "Dermatology", "Neurology", "Gynecology & Obstetrics", "Psychiatry",
    "Ophthalmology", "ENT", "Pulmonology", "Endocrinology", "Oncology",
    "General Surgery", "Emergency Medicine",
]


def get_certificates_dir():
    base_dir = os.environ.get(
        "MEDICARE_UPLOAD_DIR",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads"),
    )
    cert_dir = os.path.join(base_dir, "certificates")
    os.makedirs(cert_dir, exist_ok=True)
    return cert_dir


def save_certificate_file(file_storage):
    """
    Validate and securely store an uploaded medical registration certificate.
    Returns (ok: bool, metadata_dict_or_none, error_msg_or_none).
    """
    if not file_storage or not file_storage.filename:
        return False, None, "Medical registration certificate file is required."

    original_name = secure_filename(file_storage.filename)
    if "." not in original_name:
        return False, None, "Certificate file must have a valid extension (.png, .jpg, .jpeg, .webp, .pdf)."

    ext = original_name.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False, None, "Unsupported file format. Please upload PNG, JPG, JPEG, WEBP, or PDF."

    raw_bytes = file_storage.read()
    if not raw_bytes:
        return False, None, "Uploaded certificate file is empty."
    if len(raw_bytes) > MAX_CERTIFICATE_BYTES:
        return False, None, "Certificate file exceeds the 5 MB size limit."

    # Validate file signature / content integrity
    if ext == "pdf":
        if not raw_bytes.lstrip().startswith(b"%PDF-"):
            return False, None, "Invalid PDF file signature."
        mime_type = "application/pdf"
    else:
        try:
            img = Image.open(io.BytesIO(raw_bytes))
            img.verify()
            fmt = (img.format or ext).lower()
            if fmt not in ("png", "jpeg", "jpg", "webp"):
                return False, None, "Unsupported or corrupted image file."
            mime_type = f"image/{'jpeg' if fmt == 'jpg' else fmt}"
        except Exception:
            return False, None, "Invalid or corrupted image certificate."

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    stored_filename = f"{uuid.uuid4().hex}.{ext}"
    cert_dir = get_certificates_dir()
    abs_path = os.path.join(cert_dir, stored_filename)

    with open(abs_path, "wb") as f:
        f.write(raw_bytes)

    return (
        True,
        {
            "stored_filename": stored_filename,
            "certificate_path": abs_path,
            "certificate_original_name": original_name,
            "certificate_mime": mime_type,
            "certificate_sha256": sha256_hex,
        },
        None,
    )


# ============================================================================
# OCR EXTRACTION (REAL LOCAL OCR — NEVER FABRICATED)
# ============================================================================
def _extract_image_text_winrt(image_path):
    """Run Windows built-in WinRT OCR on an image file via winrt_ocr.ps1."""
    if os.name != "nt":
        return None, ""
    ps_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "winrt_ocr.ps1")
    if not os.path.isfile(ps_file):
        return None, ""
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                ps_file,
                "-ImgPath",
                os.path.abspath(image_path),
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if completed.returncode == 0:
            return "Windows WinRT OCR", (completed.stdout or "").strip()
    except Exception:
        pass
    return None, ""


def _extract_image_text_tesseract(image_path):
    """Fallback to pytesseract if installed on host."""
    try:
        import pytesseract
        text = pytesseract.image_to_string(Image.open(image_path))
        return "Tesseract OCR", (text or "").strip()
    except Exception:
        return None, ""


def _extract_pdf_embedded_text(pdf_path):
    """Extract embedded text operators from PDF streams without external binaries."""
    try:
        with open(pdf_path, "rb") as f:
            data = f.read()
    except Exception:
        return "PDF Text Extractor", ""

    chunks = []
    # Decompress FlateDecode streams and collect raw uncompressed text blocks
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        stream_bytes = match.group(1)
        candidates = [stream_bytes]
        try:
            candidates.insert(0, zlib.decompress(stream_bytes))
        except Exception:
            pass
        for cand in candidates:
            # Extract parenthesized PDF text literals near Tj/TJ
            for txt_m in re.finditer(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", cand):
                decoded = txt_m.group(1).decode("latin-1", errors="ignore")
                if decoded.strip():
                    chunks.append(decoded)
            for arr_m in re.finditer(rb"\[(.*?)\]\s*TJ", cand, re.DOTALL):
                inner_parts = re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr_m.group(1))
                joined = "".join(p.decode("latin-1", errors="ignore") for p in inner_parts)
                if joined.strip():
                    chunks.append(joined)
            if chunks:
                break

    text = "\n".join(chunks).strip()
    return "PDF Embedded Text Extractor", text


def extract_text_from_certificate(file_path, mime_type):
    """
    Extract text from a certificate image or PDF.
    Returns (engine_name: str, raw_text: str, parsed_fields: dict).
    """
    engine = "Unavailable"
    raw_text = ""

    if mime_type == "application/pdf":
        engine, raw_text = _extract_pdf_embedded_text(file_path)
    else:
        eng, txt = _extract_image_text_winrt(file_path)
        if eng:
            engine, raw_text = eng, txt
        else:
            eng2, txt2 = _extract_image_text_tesseract(file_path)
            if eng2:
                engine, raw_text = eng2, txt2

    parsed = parse_certificate_fields(raw_text)
    return engine, raw_text, parsed


def parse_certificate_fields(raw_text):
    """Best-effort extraction of key medical registration details from OCR text."""
    if not raw_text:
        return {
            "registration_numbers": [],
            "years": [],
            "qualifications": [],
            "council_mentions": [],
            "has_text": False,
        }

    reg_candidates = re.findall(r"\b[A-Z]{2,6}[-/\s]?\d{2,8}(?:[-/\s]?\d{2,8})?\b", raw_text.upper())
    numeric_reg = re.findall(r"\b\d{5,10}\b", raw_text)
    years = re.findall(r"\b(?:19[6-9]\d|20[0-2]\d)\b", raw_text)
    quals = [q for q in MEDICAL_QUALIFICATIONS if re.search(rf"\b{re.escape(q)}\b", raw_text, re.IGNORECASE)]
    councils = [c for c in INDIAN_MEDICAL_COUNCILS if any(w in raw_text.lower() for w in c.lower().split() if len(w) > 4)]

    return {
        "registration_numbers": list(dict.fromkeys(reg_candidates + numeric_reg))[:10],
        "years": list(dict.fromkeys(years))[:6],
        "qualifications": quals,
        "council_mentions": councils[:5],
        "has_text": True,
    }


def _norm_alnum(val):
    return re.sub(r"[^A-Z0-9]", "", (val or "").upper())


def _norm_words(val):
    cleaned = re.sub(r"[^a-z0-9\s]", " ", (val or "").lower())
    stop = {"dr", "mr", "ms", "mrs", "of", "the", "and", "in", "council", "medical", "state"}
    return [w for w in cleaned.split() if len(w) > 1 and w not in stop]


def compare_ocr_with_submission(raw_text, submitted):
    """
    Compare OCR-extracted text against submitted doctor registration fields.
    Returns structured comparison dictionary.
    """
    if not raw_text or not raw_text.strip():
        return {
            "ocr_readable": False,
            "summary": "No readable text extracted from certificate (manual visual inspection by Authority required).",
            "matched_count": 0,
            "total_checked": 6,
            "match_percentage": 0,
            "fields": {
                "full_name": {"status": "UNAVAILABLE", "submitted": submitted.get("full_name", "")},
                "license_number": {"status": "UNAVAILABLE", "submitted": submitted.get("license_number", "")},
                "state_medical_council": {"status": "UNAVAILABLE", "submitted": submitted.get("state_medical_council", "")},
                "medical_qualification": {"status": "UNAVAILABLE", "submitted": submitted.get("medical_qualification", "")},
                "university_name": {"status": "UNAVAILABLE", "submitted": submitted.get("university_name", "")},
                "year_of_passing": {"status": "UNAVAILABLE", "submitted": str(submitted.get("year_of_passing", ""))},
            },
        }

    text_lower = raw_text.lower()
    text_alnum = _norm_alnum(raw_text)

    fields_result = {}
    score = 0.0

    # 1. Registration Number
    sub_reg = submitted.get("license_number", "")
    sub_reg_alnum = _norm_alnum(sub_reg)
    if sub_reg_alnum and sub_reg_alnum in text_alnum:
        fields_result["license_number"] = {"status": "MATCH", "submitted": sub_reg}
        score += 1.0
    elif sub_reg_alnum and len(sub_reg_alnum) >= 5 and sub_reg_alnum[-5:] in text_alnum:
        fields_result["license_number"] = {"status": "PARTIAL", "submitted": sub_reg}
        score += 0.5
    else:
        fields_result["license_number"] = {"status": "NOT_FOUND", "submitted": sub_reg}

    # 2. Full Name
    name_words = _norm_words(submitted.get("full_name", ""))
    matched_name = [w for w in name_words if w in text_lower]
    if name_words and len(matched_name) == len(name_words):
        fields_result["full_name"] = {"status": "MATCH", "submitted": submitted.get("full_name", "")}
        score += 1.0
    elif matched_name:
        fields_result["full_name"] = {"status": "PARTIAL", "submitted": submitted.get("full_name", "")}
        score += 0.5
    else:
        fields_result["full_name"] = {"status": "NOT_FOUND", "submitted": submitted.get("full_name", "")}

    # 3. State Medical Council
    council_words = _norm_words(submitted.get("state_medical_council", ""))
    matched_council = [w for w in council_words if w in text_lower]
    if council_words and len(matched_council) == len(council_words):
        fields_result["state_medical_council"] = {"status": "MATCH", "submitted": submitted.get("state_medical_council", "")}
        score += 1.0
    elif matched_council:
        fields_result["state_medical_council"] = {"status": "PARTIAL", "submitted": submitted.get("state_medical_council", "")}
        score += 0.5
    else:
        fields_result["state_medical_council"] = {"status": "NOT_FOUND", "submitted": submitted.get("state_medical_council", "")}

    # 4. Medical Qualification
    qual = (submitted.get("medical_qualification") or "").strip()
    if qual and re.search(rf"\b{re.escape(qual)}\b", raw_text, re.IGNORECASE):
        fields_result["medical_qualification"] = {"status": "MATCH", "submitted": qual}
        score += 1.0
    else:
        fields_result["medical_qualification"] = {"status": "NOT_FOUND", "submitted": qual}

    # 5. University Name
    uni_words = _norm_words(submitted.get("university_name", ""))
    matched_uni = [w for w in uni_words if w in text_lower]
    if uni_words and len(matched_uni) >= max(1, len(uni_words) // 2 + (len(uni_words) % 2)):
        fields_result["university_name"] = {"status": "MATCH" if len(matched_uni) == len(uni_words) else "PARTIAL", "submitted": submitted.get("university_name", "")}
        score += 1.0 if len(matched_uni) == len(uni_words) else 0.5
    elif matched_uni:
        fields_result["university_name"] = {"status": "PARTIAL", "submitted": submitted.get("university_name", "")}
        score += 0.5
    else:
        fields_result["university_name"] = {"status": "NOT_FOUND", "submitted": submitted.get("university_name", "")}

    # 6. Year of Passing
    yr = str(submitted.get("year_of_passing") or "").strip()
    if yr and re.search(rf"\b{re.escape(yr)}\b", raw_text):
        fields_result["year_of_passing"] = {"status": "MATCH", "submitted": yr}
        score += 1.0
    else:
        fields_result["year_of_passing"] = {"status": "NOT_FOUND", "submitted": yr}

    total = 6
    pct = int(round((score / total) * 100))
    return {
        "ocr_readable": True,
        "summary": f"OCR extracted text matched {score:.1f}/{total} submitted fields ({pct}%). Admin verification still required.",
        "matched_count": score,
        "total_checked": total,
        "match_percentage": pct,
        "fields": fields_result,
    }


# ============================================================================
# OFFICIAL MEDICAL REGISTRY CHECK (NMC / NMR / STATE MEDICAL COUNCIL)
# ============================================================================
def check_official_medical_registry(registration_number, state_medical_council, full_name):
    """
    Query an authorized official medical registry API (NMC / NMR / State Medical Council)
    if configured via environment variables.
    If no official API endpoint/credentials are configured or reachable, returns an
    explicit API_UNAVAILABLE result so the request enters Admin-Assisted Verification.
    NEVER marks a doctor VERIFIED based on format or OCR alone.
    """
    nmc_url = (os.environ.get("NMC_API_URL") or "").strip()
    nmr_url = (os.environ.get("NMR_API_URL") or "").strip()
    smc_url = (os.environ.get("SMC_API_URL") or "").strip()
    api_key = (os.environ.get("NMC_API_KEY") or "").strip()

    endpoint = nmc_url or nmr_url or smc_url
    source_name = (
        "National Medical Commission (NMC) API"
        if nmc_url
        else ("National Medical Register (NMR) API" if nmr_url else "State Medical Council API")
    )

    if not endpoint:
        return {
            "checked": False,
            "verified_by_api": False,
            "status": "API_UNAVAILABLE_ADMIN_REQUIRED",
            "source": f"NMC / NMR / {state_medical_council}",
            "method": "ADMIN_ASSISTED",
            "details": (
                "Official NMC/NMR/State Medical Council API endpoint is not configured. "
                "Routed to Authority Portal for admin-assisted verification against official registry records."
            ),
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    payload = json.dumps(
        {
            "registration_number": registration_number,
            "council": state_medical_council,
            "doctor_name": full_name,
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            is_verified = bool(body.get("verified") is True)
            return {
                "checked": True,
                "verified_by_api": is_verified,
                "status": "API_VERIFIED" if is_verified else "API_NOT_FOUND",
                "source": source_name,
                "method": "OFFICIAL_API",
                "details": body.get("message") or ("Registry record confirmed." if is_verified else "Record not confirmed by API."),
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, TimeoutError) as err:
        return {
            "checked": False,
            "verified_by_api": False,
            "status": "API_UNAVAILABLE_ADMIN_REQUIRED",
            "source": f"{source_name} (Fallback to Admin-Assisted)",
            "method": "ADMIN_ASSISTED",
            "details": f"Official registry API unreachable ({type(err).__name__}). Routed to Authority Portal for admin-assisted verification.",
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
