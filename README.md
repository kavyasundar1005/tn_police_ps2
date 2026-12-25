# Cyber Patrolling & Digital Intelligence (Hackathon Prototype)

A locally deployable web application for a police Cyber Crime Wing that turns daily NCRP complaint files (CSV/XLSX) into evidence-backed, human-verified intelligence records.

> **Disclaimer:** AI outputs, red flags, and scores are recommendations only. Human verification is mandatory before final classification or any blocking, takedown, or notice. Uses placeholder branding (no State Emblem or police logos).

## Architecture
- **Backend:** FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic, PostgreSQL (SQLite supported for local dev/tests), Redis, Celery
- **Frontend:** React + TypeScript + Vite (GIGW / WCAG 2.1 AA, maroon/ivory/gold/charcoal palette, zero blue/green hues enforced by automated test)
- **Safety:** Connection-time SSRF & DNS rebinding protection, prompt-injection delimiters, LLM hallucination rejection, append-only SHA-256 hash-chained audit logs, immutable evidence storage with SHA-256 integrity verification.

## Quick Start (Local, No Docker)
```powershell
# Backend tests
$env:PYTHONPATH="backend"; python -m pytest backend/tests/ -v

# Seed synthetic demo data (~50 complaints + demo role accounts)
$env:PYTHONPATH="backend"; python -m app.seeds.demo_data

# Run Backend API
$env:PYTHONPATH="backend"; uvicorn app.main:app --host 127.0.0.1 --port 8000

# Frontend colour-policy test & dev server
cd frontend
node tests/no-blue-green.test.mjs
npm install
npm run dev
```

## Demo Accounts (Synthetic Demo Seed Only)
| Role | Username | Password |
| --- | --- | --- |
| Admin | `demo_admin` | `DemoAdminPass1!` |
| Analyst | `demo_analyst` | `DemoAnalystPass1!` |
| Reviewer | `demo_reviewer` | `DemoReviewerPass1!` |
| Authorised Signatory | `demo_signatory` | `DemoSignPass1!` |

## Docker Compose
```powershell
Copy-Item .env.example .env
# Edit .env with strong passwords and JWT_SECRET_KEY
docker compose up --build
```
