# Explainable AI-Based Framework for Early Detection of Vulnerabilities in Source Code

An end-to-end web platform that scans **Python (.py)**, **Java (.java)**, and **PHP (.php)** source code, detects common vulnerability classes, explains *why* each finding was flagged (token-level XAI), and generates downloadable PDF security reports.

## Features

- **Hybrid detection engine** — rule-based static analysis for six CWE classes, combined with a CodeBERT-compatible explainability interface:
  - SQL Injection (CWE-89)
  - Cross-Site Scripting / XSS (CWE-79)
  - Hardcoded Credentials (CWE-798)
  - Command Injection (CWE-78)
  - Path Traversal (CWE-22)
  - Weak Cryptography (CWE-327)
- **Explainable AI** — every finding carries important tokens, token importance scores, SHAP-style values, LIME-style weights, and a natural-language explanation. Attributions are deterministic: the same code always produces the same explanation.
- **Multi-user JWT authentication** — registration/login with standard-library PBKDF2-HMAC-SHA256 password hashing and per-user data isolation.
- **Security dashboard** — totals, severity distribution, language breakdown, average security score, and recent scans.
- **PDF reports** — branded ReportLab report per scan with findings, evidence, XAI summaries, and remediation guidance.
- **Optional MongoDB** — PyMongo with indexes. If MongoDB is not installed, the app automatically uses an embedded JSON store (`backend/storage/mock_db.json`) so it still works and keeps data across restarts.

## Quick Start (client machine)

Prerequisite: **Python 3.11 or newer** with "Add python.exe to PATH" enabled during installation.

| Platform | Steps |
| --- | --- |
| Windows | Double-click `run.bat` |
| macOS / Linux | Run `sh run.sh` |

The first run creates `backend/venv`, installs dependencies (2–4 minutes), starts the server, and opens the browser at **http://127.0.0.1:8000**. The same server serves both the web UI and the API.

Manual start after the first run:

```bash
backend/venv/Scripts/python backend/run.py     # Windows
backend/venv/bin/python     backend/run.py     # macOS / Linux
```

There is no Node.js, MongoDB, external scanner, or model download required to run the delivered build.

- Web UI: http://127.0.0.1:8000
- API docs: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

## What Model Was Trained?

**None.** This build does not train or download a machine-learning model, and it does not call any external AI service. Detection is performed by a deterministic, built-in rule engine (regular-expression rules for the six CWE classes above), and the "explanation" layer computes deterministic token-importance scores from a SHA-256 hash of each token. Those scores are exposed through the same response structure a real CodeBERT + SHAP pipeline would use, so the UI, PDF report, and API contract do not change.

This is intentional for an offline, easily deployable client build:

- no GPU, PyTorch, model weights, datasets, or internet access needed;
- identical results on every machine and every run;
- no false claims of measured accuracy — the dashboard reports engine metadata instead of invented metrics.

To plug in a real fine-tuned CodeBERT checkpoint later, replace `AIEngineService.predict_vulnerability` in `backend/app/services/ai_engine.py` with model inference plus SHAP/LIME, keeping the same return keys (`model_name`, `model_version`, `explanation_type`, `important_tokens`, `token_importance`, `shap_values`, `lime_explanation`, `explanation_summary`). The rest of the application requires no changes.

## Tech Stack

| Layer | Technology |
| --- | --- |
| Frontend | React 18, Tailwind CSS, React Router, Recharts, Axios, Lucide |
| Frontend build | Prebuilt `frontend/dist` served by FastAPI (esbuild + Tailwind CLI) |
| Backend | Python 3.11, FastAPI, Pydantic v2, Uvicorn |
| XAI | Deterministic token attribution (SHAP-style output), CodeBERT-compatible interface |
| Static Analysis | Built-in CWE rule engine (no external tools) |
| Database | MongoDB (PyMongo) or embedded JSON store |
| Reports | ReportLab PDF generation |
| Tests | pytest + FastAPI TestClient |

## Project Structure

```
run.bat / run.sh                # One-click launchers (create venv on first run)
backend/
├── run.py                      # Starts Uvicorn and opens the browser
├── app/
│   ├── main.py                 # FastAPI app, CORS, lifespan, routers, SPA serving
│   ├── api/routes/             # auth, scans, findings, reports, dashboard
│   ├── core/                   # settings, JWT + PBKDF2 password hashing
│   ├── database/               # MongoDB client, indexes, persistent JSON fallback
│   ├── dependencies/           # current-user dependency
│   ├── schemas/                # Pydantic request/response models
│   └── services/               # scanner, XAI engine, PDF report builder
├── tests/                      # API, scanner, upload-flow, and report tests
├── requirements.txt
└── .env.example
frontend/
├── dist/                       # Prebuilt production UI (committed)
├── public/favicon.svg
├── src/                        # React source
├── vite.config.js              # React plugin + /api proxy for development
├── tailwind.config.js
└── package.json
docs/
└── screenshots/
```

## Development (optional)

Frontend source changes require Node.js 18+:

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, proxies /api to 127.0.0.1:8000
```

Production build with Vite (when available):

```bash
npm run build
```

The committed `frontend/dist` was produced without Vite using:

```bash
cd frontend
npx esbuild ./src/main.jsx --bundle --minify --format=iife --jsx=automatic \
  --define:process.env.NODE_ENV='"production"' --outfile=dist/assets/app.js
node node_modules/tailwindcss/lib/cli.js -i ./src/index.css -o ./dist/assets/app.css \
  --content "./src/**/*.{js,jsx}" --minify
```

Run esbuild **before** Tailwind: esbuild emits its own raw `app.css` next to the bundle and would otherwise overwrite the compiled stylesheet.

## Environment Variables (`backend/.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `MONGODB_URL` | `mongodb://localhost:27017` | MongoDB connection string |
| `DATABASE_NAME` | `explainable_ai_vulnerability_db` | Database name |
| `SECRET_KEY` | change-me | JWT signing key — **change in production** |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | Token lifetime |
| `STORAGE_UPLOAD_DIR` | `./storage/uploads` | Uploaded source files |
| `STORAGE_REPORT_DIR` | `./storage/reports` | Generated PDF reports |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed origins (only needed for the Vite dev server) |

The app runs without a `.env` file using these defaults. Copy `backend/.env.example` to `backend/.env` to override them.

## API Reference

All routes are prefixed with `/api`.

| Method | Endpoint | Description |
| --- | --- | --- |
| POST | `/auth/register` | Create account, returns JWT |
| POST | `/auth/login` | Login, returns JWT |
| GET | `/auth/me` | Current user profile |
| POST | `/scans/upload` | Upload `.py` / `.java` / `.php` (max 2 MB) and run a scan |
| GET | `/scans` | List the current user's scans |
| GET | `/scans/{id}` | Scan detail with findings and explanations |
| DELETE | `/scans/{id}` | Delete a scan and its findings |
| GET | `/findings` | All findings for the current user |
| GET | `/findings/{id}` | Single finding with explanation |
| GET | `/dashboard/summary` | Aggregate counts and average score |
| GET | `/dashboard/statistics` | Language distribution, recent scans, engine metadata |
| POST | `/reports/generate` | Generate a PDF report for a scan |
| GET | `/reports/{id}/download` | Download the generated PDF (JWT required) |

## Testing

```bash
cd backend
venv/Scripts/python -m pytest        # Windows
# venv/bin/python -m pytest          # macOS / Linux
```

The suite covers:

- scanner rules for Python, Java, and PHP (including safe parameterized code and comments)
- deterministic XAI output
- authentication, duplicate registration, bad credentials
- upload validation (extension, language, empty file)
- full scan → findings → dashboard → PDF report flow
- cross-user authorization (a user cannot read/delete another user's scan or report)
- PDF generation with HTML/XML-special characters in code
- SPA/root serving behavior

Current status: **19 tests passing**.

## Detection Notes and Limitations

- The rule engine is intentionally lightweight and runs fully offline; it is not a replacement for a production SAST tool.
- The bundled explainability layer produces deterministic token attributions through a CodeBERT-compatible interface; no trained model is shipped.
- Uploads are limited to 2 MB and the three documented languages.
- The embedded JSON store is suitable for single-user/demo deployments. For multi-user production use, start MongoDB.
- The Vite production build requires Node.js; the delivered `frontend/dist` is already built, so Node.js is not needed to run the app.

## License & Attribution

Final Year B.Tech Computer Science Project.

For academic and educational use.
