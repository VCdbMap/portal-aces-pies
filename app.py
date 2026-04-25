"""
Portal básico ACES & PIES
Autor: ChatGPT

Qué hace:
- Login con usuario y contraseña
- Panel para clientes
- Descarga controlada de archivos ACES, PIES e IMAGES
- Panel admin para ver clientes y subir archivos manualmente
- Todo en un solo archivo Python
- Usa SQLite local

Instalación:
1) Crear carpeta del proyecto, por ejemplo: Portal_ACES_PIES
2) Guardar este archivo como: app.py
3) Instalar dependencias:
   pip install fastapi uvicorn python-multipart jinja2 itsdangerous passlib[bcrypt]
4) Ejecutar:
   uvicorn app:app --reload
5) Abrir en navegador:
   http://127.0.0.1:8000

Usuario admin inicial:
- usuario: admin
- contraseña: admin123

IMPORTANTE:
Cambia la contraseña del admin antes de usarlo con clientes reales.
"""

import os
import sqlite3
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
import hashlib
import secrets

# =============================
# CONFIGURACIÓN GENERAL
# =============================

APP_NAME = "GARANTI Data Portal"
SECRET_KEY = "CAMBIA_ESTA_LLAVE_SECRETA_POR_UNA_MUY_LARGA"
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "portal.db"
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"

DATA_DIR.mkdir(exist_ok=True)
STATIC_DIR.mkdir(exist_ok=True)


app = FastAPI(title=APP_NAME)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# =============================
# HTML BASE
# =============================

def page(title: str, body: str) -> HTMLResponse:
    html = f"""
    <!DOCTYPE html>
    <html lang="es">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{title}</title>
        <style>
            body {{
                margin: 0;
                font-family: Arial, sans-serif;
                background: #f4f6f8;
                color: #1f2937;
            }}
            header {{
                background: #111827;
                color: white;
                padding: 18px 32px;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }}
            header h1 {{
                margin: 0;
                font-size: 22px;
            }}
            header a {{
                color: white;
                text-decoration: none;
                margin-left: 16px;
            }}
            .container {{
                max-width: 1100px;
                margin: 32px auto;
                padding: 0 20px;
            }}
            .card {{
                background: white;
                border-radius: 14px;
                padding: 24px;
                box-shadow: 0 6px 18px rgba(0,0,0,0.08);
                margin-bottom: 24px;
            }}
            .grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
                gap: 18px;
            }}
            input, select {{
                width: 100%;
                padding: 11px;
                margin: 8px 0 16px;
                border: 1px solid #d1d5db;
                border-radius: 8px;
                box-sizing: border-box;
            }}
            button, .btn {{
                background: #2563eb;
                color: white;
                border: none;
                padding: 11px 16px;
                border-radius: 8px;
                cursor: pointer;
                text-decoration: none;
                display: inline-block;
                font-size: 14px;
            }}
            .btn-secondary {{ background: #374151; }}
            .btn-green {{ background: #059669; }}
            .btn-red {{ background: #dc2626; }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 16px;
            }}
            th, td {{
                padding: 12px;
                border-bottom: 1px solid #e5e7eb;
                text-align: left;
                font-size: 14px;
            }}
            th {{ background: #f9fafb; }}
            .muted {{ color: #6b7280; font-size: 14px; }}
            .badge {{
                display: inline-block;
                padding: 4px 8px;
                border-radius: 999px;
                background: #e0ecff;
                color: #1d4ed8;
                font-size: 12px;
                font-weight: bold;
            }}
            .login-box {{
                max-width: 420px;
                margin: 80px auto;
            }}
        </style>
    </head>
    <body>
        <header>
            <h1>{APP_NAME}</h1>
            <nav>
                <a href="/dashboard">Inicio</a>
                <a href="/logout">Cerrar sesión</a>
            </nav>
        </header>
        <div class="container">
            {body}
        </div>
    </body>
    </html>
    """
    return HTMLResponse(html)


# =============================
# BASE DE DATOS
# =============================

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    """Genera hash seguro compatible con Python 3.13 sin depender de bcrypt/passlib."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000
    )
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    """Valida contraseña contra el hash guardado."""
    try:
        algorithm, salt, stored_hash = password_hash.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            120_000
        )
        return secrets.compare_digest(dk.hex(), stored_hash)
    except Exception:
        return False


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            company_name TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            file_type TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_path TEXT NOT NULL,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    admin = cur.fetchone()
    if not admin:
        cur.execute("""
            INSERT INTO users (username, password_hash, role, company_name, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            "admin",
            hash_password("admin123"),
            "admin",
            "Garantía en Autopartes",
            1,
            datetime.now().isoformat(timespec="seconds")
        ))

    conn.commit()
    conn.close()


init_db()


# =============================
# SESIÓN / SEGURIDAD
# =============================

def current_user(request: Request) -> Optional[sqlite3.Row]:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    conn = get_conn()
    user = conn.execute("SELECT * FROM users WHERE id = ? AND active = 1", (user_id,)).fetchone()
    conn.close()
    return user


def require_login(request: Request) -> sqlite3.Row:
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="No autorizado")
    return user


def require_admin(request: Request) -> sqlite3.Row:
    user = require_login(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Solo administrador")
    return user


# =============================
# RUTAS PRINCIPALES
# =============================

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = current_user(request)
    if user:
        return RedirectResponse("/dashboard", status_code=302)

    body = """
    <div class="login-box">
        <div class="card">
            <h2>Acceso al portal</h2>
            <p class="muted">Descarga controlada de ACES, PIES e imágenes.</p>
            <form method="post" action="/login">
                <label>Usuario</label>
                <input type="text" name="username" required>

                <label>Contraseña</label>
                <input type="password" name="password" required>

                <button type="submit">Entrar</button>
            </form>
        </div>
    </div>
    """
    return page("Login", body)


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    conn = get_conn()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ? AND active = 1",
        (username.strip(),)
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password_hash"]):
        body = """
        <div class="login-box">
            <div class="card">
                <h2>Acceso incorrecto</h2>
                <p>Usuario o contraseña incorrectos.</p>
                <a class="btn" href="/">Intentar de nuevo</a>
            </div>
        </div>
        """
        return page("Error", body)

    request.session["user_id"] = user["id"]
    return RedirectResponse("/dashboard", status_code=302)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = require_login(request)

    if user["role"] == "admin":
        return RedirectResponse("/admin", status_code=302)

    conn = get_conn()
    files = conn.execute(
        "SELECT * FROM files WHERE user_id = ? ORDER BY uploaded_at DESC",
        (user["id"],)
    ).fetchall()
    conn.close()

    rows = ""
    for f in files:
        rows += f"""
        <tr>
            <td><span class="badge">{f['file_type']}</span></td>
            <td>{f['original_name']}</td>
            <td>{f['uploaded_at']}</td>
            <td><a class="btn btn-green" href="/download/{f['id']}">Descargar</a></td>
        </tr>
        """

    if not rows:
        rows = """
        <tr><td colspan="4" class="muted">Todavía no hay archivos disponibles para tu usuario.</td></tr>
        """

    body = f"""
    <div class="card">
        <h2>Bienvenido, {user['company_name']}</h2>
        <p class="muted">Aquí podrás descargar los archivos ACES, PIES e imágenes autorizados para tu cuenta.</p>
    </div>

    <div class="card">
        <h3>Archivos disponibles</h3>
        <table>
            <thead>
                <tr>
                    <th>Tipo</th>
                    <th>Archivo</th>
                    <th>Fecha de carga</th>
                    <th>Acción</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return page("Dashboard", body)


# =============================
# PANEL ADMIN
# =============================

@app.get("/admin", response_class=HTMLResponse)
def admin_panel(request: Request):
    require_admin(request)
    conn = get_conn()
    users = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()

    rows = ""
    for u in users:
        rows += f"""
        <tr>
            <td>{u['id']}</td>
            <td>{u['company_name']}</td>
            <td>{u['username']}</td>
            <td>{u['role']}</td>
            <td>{'Activo' if u['active'] else 'Inactivo'}</td>
            <td>
                <a class="btn" href="/admin/client/{u['id']}">Administrar archivos</a>
            </td>
        </tr>
        """

    body = f"""
    <div class="card">
        <h2>Panel administrador</h2>
        <p class="muted">Gestiona clientes, usuarios y archivos ACES / PIES / IMAGES.</p>
        <a class="btn btn-green" href="/admin/new-client">Crear cliente</a>
    </div>

    <div class="card">
        <h3>Usuarios / Clientes</h3>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Empresa</th>
                    <th>Usuario</th>
                    <th>Rol</th>
                    <th>Estatus</th>
                    <th>Acción</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return page("Admin", body)


@app.get("/admin/new-client", response_class=HTMLResponse)
def new_client_form(request: Request):
    require_admin(request)
    body = """
    <div class="card">
        <h2>Crear cliente</h2>
        <form method="post" action="/admin/new-client">
            <label>Nombre de empresa</label>
            <input type="text" name="company_name" required>

            <label>Usuario</label>
            <input type="text" name="username" required>

            <label>Contraseña inicial</label>
            <input type="text" name="password" required>

            <button type="submit">Crear cliente</button>
            <a class="btn btn-secondary" href="/admin">Regresar</a>
        </form>
    </div>
    """
    return page("Nuevo cliente", body)


@app.post("/admin/new-client")
def create_client(
    request: Request,
    company_name: str = Form(...),
    username: str = Form(...),
    password: str = Form(...)
):
    require_admin(request)
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO users (username, password_hash, role, company_name, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            username.strip(),
            hash_password(password.strip()),
            "client",
            company_name.strip(),
            1,
            datetime.now().isoformat(timespec="seconds")
        ))
        client_id = cur.lastrowid
        conn.commit()
        (DATA_DIR / str(client_id)).mkdir(exist_ok=True)
    except sqlite3.IntegrityError:
        conn.close()
        body = """
        <div class="card">
            <h2>Error</h2>
            <p>Ese usuario ya existe. Usa otro nombre de usuario.</p>
            <a class="btn" href="/admin/new-client">Regresar</a>
        </div>
        """
        return page("Error", body)
    conn.close()
    return RedirectResponse("/admin", status_code=302)


@app.get("/admin/client/{client_id}", response_class=HTMLResponse)
def client_files(request: Request, client_id: int):
    require_admin(request)
    conn = get_conn()
    client = conn.execute("SELECT * FROM users WHERE id = ?", (client_id,)).fetchone()
    files = conn.execute(
        "SELECT * FROM files WHERE user_id = ? ORDER BY uploaded_at DESC",
        (client_id,)
    ).fetchall()
    conn.close()

    if not client:
        raise HTTPException(status_code=404, detail="Cliente no encontrado")

    rows = ""
    for f in files:
        rows += f"""
        <tr>
            <td><span class="badge">{f['file_type']}</span></td>
            <td>{f['original_name']}</td>
            <td>{f['uploaded_at']}</td>
            <td>
                <a class="btn btn-green" href="/download/{f['id']}">Descargar</a>
                <a class="btn btn-red" href="/admin/delete-file/{f['id']}" onclick="return confirm('¿Eliminar archivo?')">Eliminar</a>
            </td>
        </tr>
        """

    if not rows:
        rows = "<tr><td colspan='4' class='muted'>Sin archivos cargados.</td></tr>"

    body = f"""
    <div class="card">
        <h2>Archivos de {client['company_name']}</h2>
        <p class="muted">Usuario: {client['username']}</p>
        <a class="btn btn-secondary" href="/admin">Regresar</a>
    </div>

    <div class="card">
        <h3>Subir archivo</h3>
        <form method="post" action="/admin/client/{client_id}/upload" enctype="multipart/form-data">
            <label>Tipo de archivo</label>
            <select name="file_type" required>
                <option value="ACES">ACES</option>
                <option value="PIES">PIES</option>
                <option value="IMAGES">IMAGES</option>
                <option value="RELEASE_NOTES">RELEASE NOTES</option>
                <option value="OTHER">OTHER</option>
            </select>

            <label>Archivo</label>
            <input type="file" name="upload" required>

            <button type="submit">Subir archivo</button>
        </form>
    </div>

    <div class="card">
        <h3>Archivos disponibles</h3>
        <table>
            <thead>
                <tr>
                    <th>Tipo</th>
                    <th>Archivo</th>
                    <th>Fecha de carga</th>
                    <th>Acción</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return page("Archivos cliente", body)


@app.post("/admin/client/{client_id}/upload")
def upload_file(
    request: Request,
    client_id: int,
    file_type: str = Form(...),
    upload: UploadFile = File(...)
):
    require_admin(request)

    conn = get_conn()
    client = conn.execute("SELECT * FROM users WHERE id = ?", (client_id,)).fetchone()
    if not client:
        conn.close()
        raise HTTPException(status_code=404, detail="Cliente no encontrado")

    client_dir = DATA_DIR / str(client_id)
    client_dir.mkdir(exist_ok=True)

    safe_name = upload.filename.replace("/", "_").replace("\\", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stored_name = f"{timestamp}_{file_type}_{safe_name}"
    stored_path = client_dir / stored_name

    with stored_path.open("wb") as buffer:
        shutil.copyfileobj(upload.file, buffer)

    conn.execute("""
        INSERT INTO files (user_id, file_type, original_name, stored_path, uploaded_at)
        VALUES (?, ?, ?, ?, ?)
    """, (
        client_id,
        file_type,
        safe_name,
        str(stored_path),
        datetime.now().isoformat(timespec="seconds")
    ))
    conn.commit()
    conn.close()

    return RedirectResponse(f"/admin/client/{client_id}", status_code=302)


@app.get("/download/{file_id}")
def download_file(request: Request, file_id: int):
    user = require_login(request)

    conn = get_conn()
    f = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()

    if not f:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    if user["role"] != "admin" and f["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="No tienes permiso para descargar este archivo")

    path = Path(f["stored_path"])
    if not path.exists():
        raise HTTPException(status_code=404, detail="El archivo ya no existe físicamente")

    return FileResponse(
        path=str(path),
        filename=f["original_name"],
        media_type="application/octet-stream"
    )


@app.get("/admin/delete-file/{file_id}")
def delete_file(request: Request, file_id: int):
    require_admin(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not f:
        conn.close()
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    client_id = f["user_id"]
    path = Path(f["stored_path"])
    if path.exists():
        path.unlink()

    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()

    return RedirectResponse(f"/admin/client/{client_id}", status_code=302)
