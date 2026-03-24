import streamlit as st
import requests
import os

# ── Config ────────────────────────────────────────────────────────────────────
BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000")

GRADE_COLORS = {
    "F":  "#e74c3c",
    "D":  "#e74c3c",
    "C":  "#e67e22",
    "B":  "#f1c40f",
    "A":  "#2ecc71",
    "A+": "#27ae60",
}

GRADE_BG = {
    "F":  "#fde8e8",
    "D":  "#fde8e8",
    "C":  "#fef3e2",
    "B":  "#fefbe2",
    "A":  "#e8fdf0",
    "A+": "#e8fdf0",
}

CHECK_LABELS = {
    "length_8":         "At least 8 characters",
    "length_12":        "At least 12 characters",
    "length_16":        "At least 16 characters",
    "has_lowercase":    "Contains lowercase letters",
    "has_uppercase":    "Contains uppercase letters",
    "has_digit":        "Contains numbers",
    "has_symbol":       "Contains special characters",
    "no_common":        "Not a common password",
    "no_keyboard_walk": "No keyboard patterns (qwerty, 12345…)",
    "no_repeating":     "No repeating characters (aaa, 111…)",
    "no_leet_swap":     "Not a simple letter substitution",
}

# ── Page setup ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Password Strength Analyzer",
    page_icon="🔐",
    layout="centered",
)

st.title("🔐 Password Strength Analyzer")
st.caption("Check how strong your password is — including breach detection via HaveIBeenPwned.")

st.info(
    "🔒 **Privacy note:** Your password is never logged or stored. "
    "Breach checks use [k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords) — "
    "only a 5-character hash prefix is sent to HaveIBeenPwned, never the full password.",
    icon=None,
)

# ── Input ─────────────────────────────────────────────────────────────────────
password = st.text_input(
    "Enter a password to analyze",
    type="password",
    placeholder="Type a password…",
)

col1, col2 = st.columns([1, 1])
with col1:
    show_password = st.checkbox("Show password")
with col2:
    analyze_btn = st.button("Analyze", use_container_width=True, type="primary")

if show_password and password:
    st.code(password, language=None)

# ── Analysis ──────────────────────────────────────────────────────────────────
if analyze_btn and password:
    with st.spinner("Analyzing…"):
        try:
            resp = requests.post(
                f"{BACKEND_URL}/analyze",
                json={"password": password},
                timeout=15,
            )
            resp.raise_for_status()
            data = resp.json()

        except requests.exceptions.ConnectionError:
            st.error("Cannot reach the backend. Is the FastAPI server running on port 8000?")
            st.stop()
        except requests.HTTPError as e:
            st.error(f"API error: {e}")
            st.stop()

    score   = data["score"]
    grade   = data["grade"]
    label   = data["label"]
    entropy = data["entropy"]
    length  = data["length"]
    checks  = data["checks"]
    suggestions = data["suggestions"]
    breached    = data.get("breached")
    breach_count = data.get("breach_count")

    color = GRADE_COLORS.get(grade, "#95a5a6")
    bg    = GRADE_BG.get(grade, "#f0f0f0")

    st.divider()

    # ── Score card ────────────────────────────────────────────────────────────
    st.markdown(
        f"""
        <div style="
            background:{bg};
            border: 2px solid {color};
            border-radius: 12px;
            padding: 24px;
            text-align: center;
            margin-bottom: 16px;
        ">
            <div style="font-size:3rem;font-weight:900;color:{color}">{grade}</div>
            <div style="font-size:1.4rem;font-weight:600;color:{color}">{label}</div>
            <div style="font-size:0.9rem;color:#666;margin-top:4px">Score: {score}/100</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Strength bar
    st.progress(score / 100)

    # ── Breach warning ────────────────────────────────────────────────────────
    if breached is True:
        st.error(
            f"⚠️ **This password has been found in {breach_count:,} data breach(es).** "
            "Do not use this password anywhere."
        )
    elif breached is False:
        st.success("✅ Not found in any known data breaches.")
    else:
        st.warning("⚠️ Breach check unavailable (HaveIBeenPwned could not be reached).")

    st.divider()

    # ── Stats + Checks ────────────────────────────────────────────────────────
    col_stats, col_checks = st.columns([1, 2])

    with col_stats:
        st.subheader("📊 Stats")
        st.metric("Length", f"{length} chars")
        st.metric("Entropy", f"{entropy} bits")
        st.metric("Score",   f"{score} / 100")

    with col_checks:
        st.subheader("✅ Checks")
        for key, label_text in CHECK_LABELS.items():
            passed = checks.get(key, False)
            icon   = "✅" if passed else "❌"
            color_text = "#2ecc71" if passed else "#e74c3c"
            st.markdown(
                f'<span style="color:{color_text}">{icon} {label_text}</span>',
                unsafe_allow_html=True,
            )

    st.divider()

    # ── Suggestions ───────────────────────────────────────────────────────────
    st.subheader("💡 Suggestions")
    for tip in suggestions:
        st.markdown(f"- {tip}")

elif analyze_btn and not password:
    st.warning("Please enter a password first.")
