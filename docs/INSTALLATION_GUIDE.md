# SentinelRE — Installation & Execution Guide (Windows)

## 1. Prerequisites
- **OS**: Windows 10/11 Pro or Enterprise (64-bit) — Pro/Enterprise required only if enabling live Hyper-V VMs.
- **Python**: Python 3.12+ (or `uv` package manager).
- **Node.js**: Node.js 20+ and npm 10+.

---

## 2. Backend Setup

From the project root (`d:\File_IRFAN\CODE\scanner`):

```powershell
# Create virtual environment with Python 3.12 via uv
uv venv .venv --python 3.12

# Install backend dependencies
uv pip install -r backend/requirements.txt
```

Verify installation:
```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\pytest.exe -v
```

---

## 3. Frontend Setup

```powershell
cd frontend
npm install
npm run build
cd ..
```

---

## 4. Running SentinelRE Locally

### Option A — Development Mode (Hot Reload)
Run `.\start-dev.ps1` or start two terminals:
- Terminal 1 (Backend):
  ```powershell
  $env:PYTHONPATH = "backend"
  .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
  ```
- Terminal 2 (Frontend):
  ```powershell
  cd frontend
  npm run dev
  ```
Access UI at `http://127.0.0.1:5173` and Swagger API Docs at `http://127.0.0.1:8000/docs`.

### Option B — Single-Process Localhost Mode
Because `frontend/dist` is built and automatically mounted by FastAPI when present:
```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`.

---

## 5. Optional PostgreSQL Scale-Out (For Multi-Million-Record Datasets)

By default SentinelRE stores data in SQLite WAL (`backend/data/sentinelre.db`). To use PostgreSQL:
```powershell
$env:SENTINEL_DATABASE_URL = "postgresql+psycopg://user:password@127.0.0.1:5432/sentinelre"
```
Then restart the FastAPI backend; SQLAlchemy automatically creates all tables and indexes.
