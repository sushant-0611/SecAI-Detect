# Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code

An end-to-end web platform that scans **Python (.py)**, **Java (.java)**, and **PHP (.php)** source code, detects common vulnerability classes, explains *why* each finding was flagged (token-level XAI), and generates downloadable PDF security reports.

![Security dashboard](docs/screenshots/dashboard.png)

## Features

- **Hybrid detection engine** — rule-based static analysis for six CWE classes, combined with a CodeBERT-style classifier interface:
  - SQL Injection (CWE-89)
  - Cross-Site Scripting / XSS (CWE-79)
  - Hardcoded Credentials (CWE-798)
  - Command Injection (CWE-78)
  - Path Traversal (CWE-22)
  - Weak Cryptography (CWE-327)
- **Explainable AI** — every finding carries important tokens, token importance scores, SHAP-style values, LIME-style weights, and a natural-language explanation. Attributions are deterministic: the same code always produces the same explanation.
- **Multi-user JWT authentication** — registration/login with bcrypt password hashing and per-user data isolation.
- **Security dashboard** — totals, severity distribution, language breakdown, average security score, and recent scans.
- **PDF reports** — branded ReportLab report per scan with findings, evidence, XAI summaries, and remediation guidance.
- **MongoDB persistence** — PyMongo with indexes, plus an automatic in-memory fallback so the demo runs without a database server.

## Tech Stack

| Layer | Technology |
| --- | --- |
| Frontend | React 18, Vite 5, Tailwind CSS, React Router, Recharts, Axios, Lucide |
| Backend | Python 3.11, FastAPI, Pydantic v2, Uvicorn |
| AI / XAI | CodeBERT-compatible classifier interface, deterministic SHAP/LIME token attribution |
| Static Analysis | Bandit/Semgrep-style rule engine (built in) |
| Database | MongoDB (PyMongo) with in-memory fallback |
| Reports | ReportLab PDF generation |
| Tests | pytest + FastAPI TestClient |

## Project Structure

```
backend/
├── app/
│   ├── main.py                 # FastAPI app, CORS, lifespan, routers
│   ├── api/routes/             # auth, scans, findings, reports, dashboard
│   ├── core/                   # settings, JWT + password hashing
│   ├── database/               # MongoDB client, indexes, in-memory fallback
│   ├── dependencies/           # current-user dependency
│   ├── schemas/                # Pydantic request/response models
│   └── services/               # scanner, XAI engine, PDF report builder
├── tests/                      # API, scanner, and report tests
├── requirements.txt
└── .env.example
frontend/
├── public/favicon.svg
├── src/
│   ├── components/ pages/ layouts/ context/ services/
│   ├── App.jsx
│   └── main.jsx
├── vite.config.js              # React plugin + /api proxy to backend
├── tailwind.config.js
└── package.json
docs/
└── screenshots/
```

## Setup & Running

### 1. Backend

```bash
cd backend
python -m venv venv

# Windows
venv\Scripts\activate
# macOS / Linux
# source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env          # Windows: copy .env.example .env
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- API docs: http://localhost:8000/docs
- Health check: http://localhost:8000/health

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. Vite proxies `/api` to `http://127.0.0.1:8000`, so no CORS setup is needed in development. To point the frontend at a different API origin, set `VITE_API_BASE_URL` (for example `http://127.0.0.1:8000/api`).

Production build:

```bash
npm run build
```

### 3. MongoDB (optional)

If `mongodb://localhost:27017` is reachable, data is stored in MongoDB. If not, the backend automatically falls back to an in-memory store and logs a warning. The in-memory store resets when the backend restarts.

```bash
mongod --dbpath "C:\data\db"
```

### Environment variables (`backend/.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `MONGODB_URL` | `mongodb://localhost:27017` | MongoDB connection string |
| `DATABASE_NAME` | `explainable_ai_vulnerability_db` | Database name |
| `SECRET_KEY` | change-me | JWT signing key — **change in production** |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | Token lifetime |
| `STORAGE_UPLOAD_DIR` | `./storage/uploads` | Uploaded source files |
| `STORAGE_REPORT_DIR` | `./storage/reports` | Generated PDF reports |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed origins |

## API Reference

All routes are prefixed with `/api`.

| Method | Endpoint | Description |
| --- | --- | --- |
| POST | `/auth/register` | Create account, returns JWT |
| POST | `/auth/login` | Login, returns JWT |
| GET | `/auth/me` | Current user profile |
| POST | `/scans/upload` | Upload `.py` / `.java` / `.php` (max 2 MB) and run a scan |
| GET | `/scans` | List the current user's scans |
| GET | `/scans/{id}` | Scan detail with findings and XAI explanations |
| DELETE | `/scans/{id}` | Delete a scan and its findings |
| GET | `/findings` | All findings for the current user |
| GET | `/findings/{id}` | Single finding with explanation |
| GET | `/dashboard/summary` | Aggregate counts and average score |
| GET | `/dashboard/statistics` | Language distribution, recent scans, model metrics |
| POST | `/reports/generate` | Generate a PDF report for a scan |
| GET | `/reports/{id}/download` | Download the generated PDF (JWT required) |

## Testing

```bash
cd backend
venv\Scripts\python -m pytest        # Windows
# source venv/bin/activate && python -m pytest
```

The suite covers:

- scanner rules for Python, Java, and PHP (including safe parameterized code and comments)
- deterministic XAI output
- authentication, duplicate registration, bad credentials
- upload validation (extension, language, empty file)
- full scan → findings → dashboard → PDF report flow
- cross-user authorization (a user cannot read/delete another user's scan or report)
- PDF generation with HTML/XML-special characters in code

Current status: **18 tests passing**.

## Detection Notes and Limitations

- The rule engine is intentionally lightweight and runs fully offline; it is not a replacement for a production SAST tool.
- The bundled explainability layer produces deterministic token attributions through a CodeBERT-compatible interface. A fine-tuned CodeBERT checkpoint can be plugged into `backend/app/services/ai_engine.py` without changing the API contract.
- Uploads are limited to 2 MB and the three documented languages.
- The in-memory database fallback is for demos and development; start MongoDB for persistent storage.

## License & Attribution

Final Year B.Tech Computer Science Project.

For academic and educational use.
