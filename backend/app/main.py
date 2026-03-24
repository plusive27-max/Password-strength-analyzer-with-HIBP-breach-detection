from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional
import hashlib
import math
import re
import httpx
import logging

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(title="Password Strength Analyzer API", version="1.0.0")

# ── Common weak passwords (top 20 — extend as needed) ────────────────────────
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123",
    "password1", "111111", "iloveyou", "admin", "welcome",
    "monkey", "dragon", "master", "letmein", "login",
    "sunshine", "princess", "football", "shadow", "superman",
    "michael", "password123", "qwerty123", "1q2w3e4r", "passw0rd",
}

# Keyboard walk patterns
KEYBOARD_WALKS = [
    "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl",
    "zxcvbn", "1234567890", "0987654321",
]

# ── Schemas ───────────────────────────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    password: str

class AnalyzeResponse(BaseModel):
    score: int                          # 0–100
    grade: str                          # F / D / C / B / A / A+
    label: str                          # Weak / Fair / Good / Strong / Very Strong
    entropy: float                      # bits
    length: int
    checks: dict                        # individual check results
    suggestions: List[str]
    breached: Optional[bool] = None     # None = check failed, True/False = result
    breach_count: Optional[int] = None

# ── Helpers ───────────────────────────────────────────────────────────────────

def _calc_entropy(password: str) -> float:
    """Shannon entropy in bits based on character pool size."""
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"\d", password):    pool += 10
    if re.search(r"[ !\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~]", password): pool += 33
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def _has_keyboard_walk(password: str) -> bool:
    lower = password.lower()
    return any(walk in lower for walk in KEYBOARD_WALKS)


def _has_repeating_chars(password: str) -> bool:
    """Check for 3+ consecutive identical characters."""
    return bool(re.search(r"(.)\1{2,}", password))


def _has_common_substitutions_only(password: str) -> bool:
    """Detect passwords that are just common words with l33t substitutions."""
    normalized = (
        password.lower()
        .replace("@", "a").replace("3", "e").replace("1", "i")
        .replace("0", "o").replace("5", "s").replace("$", "s")
        .replace("+", "t").replace("4", "a")
    )
    return normalized in COMMON_PASSWORDS


def _run_checks(password: str) -> dict:
    return {
        "length_8":          len(password) >= 8,
        "length_12":         len(password) >= 12,
        "length_16":         len(password) >= 16,
        "has_lowercase":     bool(re.search(r"[a-z]", password)),
        "has_uppercase":     bool(re.search(r"[A-Z]", password)),
        "has_digit":         bool(re.search(r"\d", password)),
        "has_symbol":        bool(re.search(r"[^a-zA-Z0-9]", password)),
        "no_common":         password.lower() not in COMMON_PASSWORDS,
        "no_keyboard_walk":  not _has_keyboard_walk(password),
        "no_repeating":      not _has_repeating_chars(password),
        "no_leet_swap":      not _has_common_substitutions_only(password),
    }


def _score_password(checks: dict, entropy: float) -> int:
    """
    Weighted scoring:
      - Entropy contributes up to 50 points
      - Checks contribute up to 50 points
    """
    # Entropy score (cap at 80 bits = 50 points)
    entropy_score = min(50, int((entropy / 80) * 50))

    # Check score — weighted
    weights = {
        "length_8":         5,
        "length_12":        8,
        "length_16":        5,
        "has_lowercase":    4,
        "has_uppercase":    5,
        "has_digit":        5,
        "has_symbol":       8,
        "no_common":        5,
        "no_keyboard_walk": 3,
        "no_repeating":     3,
        "no_leet_swap":     4,  # extra penalty for lazy substitutions
    }

    check_score = sum(w for k, w in weights.items() if checks.get(k))
    # Normalise to 50
    max_check = sum(weights.values())
    check_score = int((check_score / max_check) * 50)

    return min(100, entropy_score + check_score)


def _grade(score: int) -> tuple[str, str]:
    if score < 20: return "F",  "Very Weak"
    if score < 40: return "D",  "Weak"
    if score < 60: return "C",  "Fair"
    if score < 75: return "B",  "Good"
    if score < 90: return "A",  "Strong"
    return              "A+", "Very Strong"


def _suggestions(password: str, checks: dict, breached: Optional[bool]) -> List[str]:
    tips = []

    if not checks["length_8"]:
        tips.append("Use at least 8 characters.")
    elif not checks["length_12"]:
        tips.append("Aim for 12+ characters for better security.")
    elif not checks["length_16"]:
        tips.append("16+ characters makes brute-force attacks impractical.")

    if not checks["has_uppercase"]:
        tips.append("Add uppercase letters (A–Z).")
    if not checks["has_lowercase"]:
        tips.append("Add lowercase letters (a–z).")
    if not checks["has_digit"]:
        tips.append("Include at least one number.")
    if not checks["has_symbol"]:
        tips.append("Add a special character (!, @, #, $, etc.).")
    if not checks["no_common"]:
        tips.append("This is one of the most common passwords — change it immediately.")
    if not checks["no_keyboard_walk"]:
        tips.append("Avoid keyboard patterns like 'qwerty' or '123456'.")
    if not checks["no_repeating"]:
        tips.append("Avoid repeating characters (e.g. 'aaa', '111').")
    if not checks["no_leet_swap"]:
        tips.append("Simple letter-to-symbol swaps (p@ssw0rd) are well known to attackers.")
    if breached:
        tips.append("⚠️ This password has appeared in data breaches — do not use it.")

    if not tips:
        tips.append("Great password! Consider using a password manager to store it safely.")

    return tips


async def _check_hibp(password: str) -> tuple[Optional[bool], Optional[int]]:
    """
    Check HaveIBeenPwned using k-anonymity:
    Only the first 5 chars of the SHA-1 hash are sent — the full password never leaves.
    """
    try:
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]

        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                headers={"Add-Padding": "true"},
            )

        if resp.status_code != 200:
            return None, None

        for line in resp.text.splitlines():
            hash_suffix, count = line.split(":")
            if hash_suffix == suffix:
                return True, int(count)

        return False, 0

    except Exception as exc:
        logger.warning("HIBP check failed: %s", exc)
        return None, None


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
def health():
    return {"status": "ok", "message": "Password Strength Analyzer API is running"}


@app.post("/analyze", response_model=AnalyzeResponse, tags=["Analyze"])
async def analyze(req: AnalyzeRequest):
    """
    Analyze a password and return a full strength report.
    The password is never logged or stored.
    """
    password = req.password

    entropy = _calc_entropy(password)
    checks  = _run_checks(password)
    score   = _score_password(checks, entropy)
    grade, label = _grade(score)

    breached, breach_count = await _check_hibp(password)

    # Penalise score if breached
    if breached:
        score = min(score, 30)
        grade, label = _grade(score)

    suggestions = _suggestions(password, checks, breached)

    return AnalyzeResponse(
        score=score,
        grade=grade,
        label=label,
        entropy=entropy,
        length=len(password),
        checks=checks,
        suggestions=suggestions,
        breached=breached,
        breach_count=breach_count,
    )
