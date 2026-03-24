# 🔐 Password Strength Analyzer

![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi)
![Streamlit](https://img.shields.io/badge/Streamlit-frontend-FF4B4B?logo=streamlit)
![HaveIBeenPwned](https://img.shields.io/badge/HaveIBeenPwned-breach%20check-red)
![Docker](https://img.shields.io/badge/Docker-compose-2496ED?logo=docker)

A cybersecurity tool that analyzes password strength using entropy scoring, pattern detection, and real-time breach checking via the **HaveIBeenPwned API**.

> 🔒 **Privacy first:** Your password is never logged or stored. Breach checks use [k-anonymity](https://haveibeenpwned.com/API/v3#PwnedPasswords) — only a 5-character SHA-1 hash prefix is sent, never the full password.

---

## ✨ Features

- 📊 **Entropy scoring** — mathematically measures password randomness in bits
- 🔴 **Breach detection** — checks HaveIBeenPwned without ever sending your full password
- 🎯 **Pattern detection** — catches keyboard walks, repeating characters, and l33t substitutions
- 📋 **11-point checklist** — length, character variety, common passwords, and more
- 💡 **Actionable suggestions** — specific tips to improve weak passwords
- 🏆 **Grade system** — F through A+ with a visual strength bar
- 🐳 **Docker support** — one command to run everything

---

## 🚀 Quick Start

### Option A — Docker (recommended)

```bash
git clone https://github.com/plusive27-max/password-analyzer.git
cd password-analyzer

docker compose up --build
```

Open **http://localhost:8501**

---

### Option B — Manual

```bash
git clone https://github.com/plusive27-max/password-analyzer.git
cd password-analyzer

pip install -r requirements.txt

# Terminal 1 — backend
uvicorn backend.app.main:app --reload --port 8000

# Terminal 2 — frontend
streamlit run frontend/app.py
```

Open **http://localhost:8501**

---

## 🧠 How the Score Works

The score (0–100) is made up of two equally weighted components:

| Component | Max Points | Details |
|---|---|---|
| **Entropy** | 50 | Based on character pool size × password length |
| **Checks** | 50 | 11 weighted checks (length, variety, patterns) |

A breach detection hit caps the score at **30** regardless of other factors.

### Grading Scale

| Score | Grade | Label |
|---|---|---|
| 0–19   | F  | Very Weak   |
| 20–39  | D  | Weak        |
| 40–59  | C  | Fair        |
| 60–74  | B  | Good        |
| 75–89  | A  | Strong      |
| 90–100 | A+ | Very Strong |

---

## 🔒 How the Breach Check Works (k-Anonymity)

1. SHA-1 hash of your password is computed **locally**
2. Only the **first 5 characters** of that hash are sent to HaveIBeenPwned
3. HaveIBeenPwned returns all hashes starting with those 5 characters (~500 results)
4. Your full hash is compared **locally** against the returned list
5. **Your actual password never leaves your machine**

---

## 📁 Project Structure

```
password-analyzer/
├── backend/
│   └── app/
│       └── main.py          # FastAPI — scoring, pattern detection, HIBP check
├── frontend/
│   └── app.py               # Streamlit UI
├── Dockerfile.backend
├── Dockerfile.frontend
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## 🗺️ Roadmap

- [ ] Password generator with configurable rules
- [ ] Bulk password file analysis
- [ ] Passphrase strength support
- [ ] Time-to-crack estimation
- [ ] Export report as PDF

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Streamlit |
| Backend | FastAPI |
| Breach check | HaveIBeenPwned API (k-anonymity) |
| HTTP client | httpx (async) |
| Containers | Docker + Docker Compose |

---

Built by [plusive27-max](https://github.com/plusive27-max)
