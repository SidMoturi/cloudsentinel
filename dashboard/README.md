# CloudSentinel Dashboard

Local two-process setup: a FastAPI backend that runs scans, and a React dev
server for the UI.

## One-time setup

Backend dependencies (from the repo root, in your venv):

```bash
pip install -e ".[dashboard]"
```

Frontend dependencies:

```bash
cd dashboard
npm install
```

## Running it (two terminals)

Terminal 1 — the API (from the repo root, venv active):

```bash
uvicorn cloudsentinel.api.server:app --reload --port 8000
```

Terminal 2 — the dashboard:

```bash
cd dashboard
npm run dev
```

Then open the URL Vite prints (http://localhost:5173). Click **Run scan**. The
backend scans your AWS account with the `cloudsentinel` profile, evaluates all
policies, scores the findings, and the dashboard renders them ranked by risk.

## How it fits together

- The backend (`cloudsentinel/api/server.py`) calls the same scanner and engine the CLI uses.
- `POST /scan` runs a fresh scan; `GET /findings` returns the last results.
- The dashboard reads that data and renders the posture readout, severity tiles,
  and the ranked findings list with expandable risk breakdowns.
