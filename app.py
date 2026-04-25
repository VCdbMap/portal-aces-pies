"""
MAP-app Data Portal
Portal básico para distribución controlada de archivos ACES, PIES, imágenes, CSV, Excel, etc.

Funciones principales:
- Login con usuario y contraseña
- Clientes pueden cambiar su propia contraseña
- Admin puede crear, editar, activar/desactivar y eliminar clientes
- Admin sube archivos UNA sola vez a una biblioteca central
- Admin asigna permisos de descarga por cliente
- Archivos con filtros por Tipo, Marca y Clase
- Clientes solo ven y descargan archivos autorizados
- SQLite local

Instalación:
    pip install fastapi uvicorn python-multipart itsdangerous

Ejecución local:
    uvicorn app:app --reload

Usuario admin inicial si no existe portal.db:
    Usuario: admin
    Contraseña: Garanti12#
"""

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
import html

# =============================
# CONFIGURACIÓN GENERAL
# =============================

APP_NAME = "File Sharing Data Portal"
SECRET_KEY = "CAMBIA_ESTA_LLAVE_SECRETA_POR_UNA_MUY_LARGA"
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "portal.db"
DATA_DIR = BASE_DIR / "data"
LIBRARY_DIR = DATA_DIR / "library"
STATIC_DIR = BASE_DIR / "static"

DATA_DIR.mkdir(exist_ok=True)
LIBRARY_DIR.mkdir(exist_ok=True)
STATIC_DIR.mkdir(exist_ok=True)

app = FastAPI(title=APP_NAME)
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# =============================
# UTILIDADES HTML
# =============================

def esc(value) -> str:
    return html.escape(str(value or ""), quote=True)


def page(title: str, body: str) -> HTMLResponse:
    html_doc = f"""
    <!DOCTYPE html>
    <html lang="es">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{esc(title)}</title>
        <style>
            body {{ margin: 0; font-family: Arial, sans-serif; background: #f4f6f8; color: #1f2937; }}
            header {{ background: #111827; color: white; padding: 18px 32px; display: flex; justify-content: space-between; align-items: center; }}
            header h1 {{ margin: 0; font-size: 22px; }}
            header a {{ color: white; text-decoration: none; margin-left: 16px; }}
            .container {{ max-width: 1250px; margin: 32px auto; padding: 0 20px; }}
            .card {{ background: white; border-radius: 14px; padding: 24px; box-shadow: 0 6px 18px rgba(0,0,0,0.08); margin-bottom: 24px; }}
            .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 18px; }}
            input, select {{ width: 100%; padding: 11px; margin: 8px 0 16px; border: 1px solid #d1d5db; border-radius: 8px; box-sizing: border-box; }}
            button, .btn {{ background: #2563eb; color: white; border: none; padding: 10px 13px; border-radius: 8px; cursor: pointer; text-decoration: none; display: inline-block; font-size: 14px; margin: 2px; }}
            .btn-secondary {{ background: #374151; }}
            .btn-green {{ background: #059669; }}
            .btn-red {{ background: #dc2626; }}
            .btn-orange {{ background: #d97706; }}
            .btn-purple {{ background: #7c3aed; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
            th, td {{ padding: 12px; border-bottom: 1px solid #e5e7eb; text-align: left; font-size: 14px; vertical-align: middle; }}
            th {{ background: #f9fafb; }}
            .muted {{ color: #6b7280; font-size: 14px; }}
            .badge {{ display: inline-block; padding: 4px 8px; border-radius: 999px; background: #e0ecff; color: #1d4ed8; font-size: 12px; font-weight: bold; }}
            .badge-green {{ background: #dcfce7; color: #166534; }}
            .badge-red {{ background: #fee2e2; color: #991b1b; }}
            .login-box {{ max-width: 420px; margin: 80px auto; }}
            .actions {{ display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }}
            .actions form {{ display: inline; margin: 0; }}
            .warning {{ background: #fff7ed; border: 1px solid #fed7aa; color: #9a3412; padding: 12px; border-radius: 10px; margin-bottom: 16px; }}
            .success {{ background: #ecfdf5; border: 1px solid #bbf7d0; color: #166534; padding: 12px; border-radius: 10px; margin-bottom: 16px; }}
            .small {{ font-size: 12px; }}
        </style>
    </head>
    <body>
        <header>
            <h1>{esc(APP_NAME)}</h1>
            <nav>
                <a href="/dashboard">Inicio</a>
                <a href="/account/password">Mi contraseña</a>
                <a href="/logout">Cerrar sesión</a>
            </nav>
        </header>
        <div class="container">{body}</div>
    </body>
    </html>
    """
    return HTMLResponse(html_doc)


def error_page(message: str, back_url: str = "/admin") -> HTMLResponse:
    return page("Error", f"""
    <div class="card">
        <h2>Error</h2>
        <p>{esc(message)}</p>
        <a class="btn" href="{esc(back_url)}">Regresar</a>
    </div>
    """)


def success_page(message: str, back_url: str = "/dashboard") -> HTMLResponse:
    return page("Listo", f"""
    <div class="card">
        <h2>Listo</h2>
        <p>{esc(message)}</p>
        <a class="btn" href="{esc(back_url)}">Continuar</a>
    </div>
    """)


# =============================
# BASE DE DATOS
# =============================

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256${salt}${dk.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        algorithm, salt, stored_hash = password_hash.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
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

    # Tabla anterior. Se conserva por compatibilidad, pero el nuevo flujo usa global_files + file_permissions.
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

    cur.execute("""
        CREATE TABLE IF NOT EXISTS global_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_type TEXT NOT NULL,
            brand TEXT NOT NULL,
            file_class TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_path TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            uploaded_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS file_permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            granted_at TEXT NOT NULL,
            UNIQUE(file_id, user_id),
            FOREIGN KEY(file_id) REFERENCES global_files(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    admin = cur.fetchone()
    if not admin:
        cur.execute("""
            INSERT INTO users (username, password_hash, role, company_name, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, ("admin", hash_password("Garanti12#"), "admin", "MAP-app", 1, datetime.now().isoformat(timespec="seconds")))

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
# LOGIN / DASHBOARD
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
    user = conn.execute("SELECT * FROM users WHERE username = ? AND active = 1", (username.strip(),)).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password_hash"]):
        return error_page("Usuario o contraseña incorrectos.", "/")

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

    file_type = request.query_params.get("file_type", "").strip()
    brand = request.query_params.get("brand", "").strip()
    file_class = request.query_params.get("file_class", "").strip()

    where = ["p.user_id = ?", "gf.active = 1"]
    params = [user["id"]]
    if file_type:
        where.append("gf.file_type = ?")
        params.append(file_type)
    if brand:
        where.append("gf.brand = ?")
        params.append(brand)
    if file_class:
        where.append("gf.file_class = ?")
        params.append(file_class)

    conn = get_conn()
    files = conn.execute(f"""
        SELECT gf.*
        FROM global_files gf
        INNER JOIN file_permissions p ON p.file_id = gf.id
        WHERE {' AND '.join(where)}
        ORDER BY gf.uploaded_at DESC
    """, params).fetchall()

    types = conn.execute("""
        SELECT DISTINCT gf.file_type
        FROM global_files gf
        INNER JOIN file_permissions p ON p.file_id = gf.id
        WHERE p.user_id = ? AND gf.active = 1
        ORDER BY gf.file_type
    """, (user["id"],)).fetchall()
    brands = conn.execute("""
        SELECT DISTINCT gf.brand
        FROM global_files gf
        INNER JOIN file_permissions p ON p.file_id = gf.id
        WHERE p.user_id = ? AND gf.active = 1
        ORDER BY gf.brand
    """, (user["id"],)).fetchall()
    classes = conn.execute("""
        SELECT DISTINCT gf.file_class
        FROM global_files gf
        INNER JOIN file_permissions p ON p.file_id = gf.id
        WHERE p.user_id = ? AND gf.active = 1
        ORDER BY gf.file_class
    """, (user["id"],)).fetchall()
    conn.close()

    def option_rows(items, selected):
        out = '<option value="">Todos</option>'
        for item in items:
            value = item[0]
            sel = "selected" if value == selected else ""
            out += f'<option value="{esc(value)}" {sel}>{esc(value)}</option>'
        return out

    rows = ""
    for f in files:
        rows += f"""
        <tr>
            <td><span class="badge">{esc(f['file_type'])}</span></td>
            <td>{esc(f['brand'])}</td>
            <td>{esc(f['file_class'])}</td>
            <td>{esc(f['original_name'])}</td>
            <td>{esc(f['uploaded_at'])}</td>
            <td><a class="btn btn-green" href="/download/{f['id']}">Descargar</a></td>
        </tr>
        """
    if not rows:
        rows = '<tr><td colspan="6" class="muted">No hay archivos disponibles con esos filtros.</td></tr>'

    body = f"""
    <div class="card">
        <h2>Bienvenido, {esc(user['company_name'])}</h2>
        <p class="muted">Aquí podrás descargar los archivos autorizados para tu cuenta.</p>
        <a class="btn btn-purple" href="/account/password">Cambiar mi contraseña</a>
    </div>

    <div class="card">
        <h3>Filtros</h3>
        <form method="get" action="/dashboard">
            <div class="grid">
                <div><label>Tipo</label><select name="file_type">{option_rows(types, file_type)}</select></div>
                <div><label>Marca</label><select name="brand">{option_rows(brands, brand)}</select></div>
                <div><label>Clase</label><select name="file_class">{option_rows(classes, file_class)}</select></div>
            </div>
            <button type="submit">Filtrar</button>
            <a class="btn btn-secondary" href="/dashboard">Limpiar</a>
        </form>
    </div>

    <div class="card">
        <h3>Archivos disponibles</h3>
        <table>
            <thead>
                <tr>
                    <th>Tipo</th><th>Marca</th><th>Clase</th><th>Archivo</th><th>Fecha</th><th>Acción</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return page("Dashboard", body)


# =============================
# CAMBIO DE CONTRASEÑA PROPIA
# =============================

@app.get("/account/password", response_class=HTMLResponse)
def my_password_form(request: Request):
    user = require_login(request)
    body = f"""
    <div class="card">
        <h2>Cambiar mi contraseña</h2>
        <p class="muted">Usuario: <strong>{esc(user['username'])}</strong></p>
        <form method="post" action="/account/password">
            <label>Contraseña actual</label>
            <input type="password" name="current_password" required>
            <label>Nueva contraseña</label>
            <input type="password" name="new_password" minlength="8" required>
            <label>Confirmar nueva contraseña</label>
            <input type="password" name="confirm_password" minlength="8" required>
            <button type="submit">Actualizar contraseña</button>
            <a class="btn btn-secondary" href="/dashboard">Regresar</a>
        </form>
    </div>
    """
    return page("Cambiar contraseña", body)


@app.post("/account/password")
def my_password_update(request: Request, current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...)):
    user = require_login(request)

    if not verify_password(current_password, user["password_hash"]):
        return error_page("La contraseña actual no es correcta.", "/account/password")
    if new_password.strip() != confirm_password.strip():
        return error_page("La nueva contraseña y la confirmación no coinciden.", "/account/password")
    if len(new_password.strip()) < 8:
        return error_page("La nueva contraseña debe tener mínimo 8 caracteres.", "/account/password")

    conn = get_conn()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password.strip()), user["id"]))
    conn.commit()
    conn.close()
    request.session.clear()
    return success_page("Contraseña actualizada. Por seguridad, inicia sesión nuevamente.", "/")


# =============================
# ADMIN PRINCIPAL
# =============================

@app.get("/admin", response_class=HTMLResponse)
def admin_panel(request: Request):
    require_admin(request)
    conn = get_conn()
    users = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()

    rows = ""
    for u in users:
        status_badge = '<span class="badge badge-green">Activo</span>' if u["active"] else '<span class="badge badge-red">Inactivo</span>'
        toggle_text = "Desactivar" if u["active"] else "Activar"
        toggle_class = "btn-orange" if u["active"] else "btn-green"
        delete_button = ""
        if u["role"] != "admin":
            delete_button = f"""
            <form method="post" action="/admin/user/{u['id']}/delete" onsubmit="return confirm('¿Seguro que deseas eliminar este cliente? Se eliminarán también sus permisos y archivos anteriores propios. Esta acción no se puede deshacer.')">
                <button class="btn btn-red" type="submit">Eliminar</button>
            </form>
            """
        rows += f"""
        <tr>
            <td>{u['id']}</td>
            <td>{esc(u['company_name'])}</td>
            <td>{esc(u['username'])}</td>
            <td>{esc(u['role'])}</td>
            <td>{status_badge}</td>
            <td>
                <div class="actions">
                    <a class="btn btn-green" href="/admin/permissions/client/{u['id']}">Permisos</a>
                    <a class="btn btn-secondary" href="/admin/user/{u['id']}/edit">Editar</a>
                    <a class="btn btn-purple" href="/admin/user/{u['id']}/password">Contraseña</a>
                    <form method="post" action="/admin/user/{u['id']}/toggle-active" onsubmit="return confirm('¿Confirmas cambiar el estatus de este usuario?')">
                        <button class="btn {toggle_class}" type="submit">{toggle_text}</button>
                    </form>
                    {delete_button}
                </div>
            </td>
        </tr>
        """

    body = f"""
    <div class="card">
        <h2>Panel administrador</h2>
        <p class="muted">Gestiona clientes, biblioteca central de archivos y permisos de descarga.</p>
        <a class="btn btn-green" href="/admin/new-client">Crear cliente</a>
        <a class="btn" href="/admin/files">Biblioteca de archivos</a>
    </div>
    <div class="card">
        <h3>Usuarios / Clientes</h3>
        <table>
            <thead><tr><th>ID</th><th>Empresa</th><th>Usuario</th><th>Rol</th><th>Estatus</th><th>Acción</th></tr></thead>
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
            <label>Nombre de empresa</label><input type="text" name="company_name" required>
            <label>Usuario</label><input type="text" name="username" required>
            <label>Contraseña inicial</label><input type="text" name="password" minlength="8" required>
            <button type="submit">Crear cliente</button>
            <a class="btn btn-secondary" href="/admin">Regresar</a>
        </form>
    </div>
    """
    return page("Nuevo cliente", body)


@app.post("/admin/new-client")
def create_client(request: Request, company_name: str = Form(...), username: str = Form(...), password: str = Form(...)):
    require_admin(request)
    if len(password.strip()) < 8:
        return error_page("La contraseña debe tener mínimo 8 caracteres.", "/admin/new-client")
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO users (username, password_hash, role, company_name, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (username.strip(), hash_password(password.strip()), "client", company_name.strip(), 1, datetime.now().isoformat(timespec="seconds")))
        client_id = cur.lastrowid
        conn.commit()
        (DATA_DIR / str(client_id)).mkdir(exist_ok=True)
    except sqlite3.IntegrityError:
        conn.close()
        return error_page("Ese usuario ya existe. Usa otro nombre de usuario.", "/admin/new-client")
    conn.close()
    return RedirectResponse("/admin", status_code=302)


# =============================
# GESTIÓN DE USUARIOS
# =============================

@app.get("/admin/user/{user_id}/edit", response_class=HTMLResponse)
def edit_user_form(request: Request, user_id: int):
    require_admin(request)
    conn = get_conn()
    user_to_edit = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user_to_edit:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    role_options = ""
    for role in ["client", "admin"]:
        selected = "selected" if user_to_edit["role"] == role else ""
        role_options += f'<option value="{role}" {selected}>{role}</option>'
    active_yes = "selected" if user_to_edit["active"] == 1 else ""
    active_no = "selected" if user_to_edit["active"] == 0 else ""

    body = f"""
    <div class="card">
        <h2>Editar usuario / cliente</h2>
        <form method="post" action="/admin/user/{user_id}/edit">
            <label>Nombre de empresa</label><input type="text" name="company_name" value="{esc(user_to_edit['company_name'])}" required>
            <label>Usuario</label><input type="text" name="username" value="{esc(user_to_edit['username'])}" required>
            <label>Rol</label><select name="role" required>{role_options}</select>
            <label>Estatus</label><select name="active" required><option value="1" {active_yes}>Activo</option><option value="0" {active_no}>Inactivo</option></select>
            <button type="submit">Guardar cambios</button>
            <a class="btn btn-secondary" href="/admin">Regresar</a>
        </form>
    </div>
    """
    return page("Editar usuario", body)


@app.post("/admin/user/{user_id}/edit")
def edit_user(request: Request, user_id: int, company_name: str = Form(...), username: str = Form(...), role: str = Form(...), active: int = Form(...)):
    current_admin = require_admin(request)
    if role not in ["admin", "client"]:
        return error_page("Rol inválido.", f"/admin/user/{user_id}/edit")

    conn = get_conn()
    user_to_edit = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user_to_edit:
        conn.close()
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    if user_id == current_admin["id"] and (role != "admin" or int(active) != 1):
        conn.close()
        return error_page("No puedes quitarte el rol admin ni desactivarte a ti mismo.", f"/admin/user/{user_id}/edit")

    try:
        conn.execute("UPDATE users SET company_name = ?, username = ?, role = ?, active = ? WHERE id = ?", (company_name.strip(), username.strip(), role, int(active), user_id))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return error_page("Ese nombre de usuario ya existe. Usa otro.", f"/admin/user/{user_id}/edit")
    conn.close()
    return RedirectResponse("/admin", status_code=302)


@app.get("/admin/user/{user_id}/password", response_class=HTMLResponse)
def change_password_form(request: Request, user_id: int):
    require_admin(request)
    conn = get_conn()
    user_to_edit = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not user_to_edit:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    body = f"""
    <div class="card">
        <h2>Cambiar contraseña</h2>
        <p class="muted">Usuario: <strong>{esc(user_to_edit['username'])}</strong> | Empresa: <strong>{esc(user_to_edit['company_name'])}</strong></p>
        <form method="post" action="/admin/user/{user_id}/password">
            <label>Nueva contraseña</label><input type="text" name="new_password" minlength="8" required>
            <label>Confirmar nueva contraseña</label><input type="text" name="confirm_password" minlength="8" required>
            <button type="submit">Actualizar contraseña</button>
            <a class="btn btn-secondary" href="/admin">Regresar</a>
        </form>
    </div>
    """
    return page("Cambiar contraseña", body)


@app.post("/admin/user/{user_id}/password")
def change_password(request: Request, user_id: int, new_password: str = Form(...), confirm_password: str = Form(...)):
    require_admin(request)
    if new_password.strip() != confirm_password.strip():
        return error_page("Las contraseñas no coinciden.", f"/admin/user/{user_id}/password")
    if len(new_password.strip()) < 8:
        return error_page("La contraseña debe tener mínimo 8 caracteres.", f"/admin/user/{user_id}/password")
    conn = get_conn()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password.strip()), user_id))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin", status_code=302)


@app.post("/admin/user/{user_id}/toggle-active")
def toggle_active(request: Request, user_id: int):
    current_admin = require_admin(request)
    if user_id == current_admin["id"]:
        return error_page("No puedes desactivarte a ti mismo.", "/admin")
    conn = get_conn()
    user_to_edit = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user_to_edit:
        conn.close()
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    new_status = 0 if user_to_edit["active"] == 1 else 1
    conn.execute("UPDATE users SET active = ? WHERE id = ?", (new_status, user_id))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin", status_code=302)


@app.post("/admin/user/{user_id}/delete")
def delete_user(request: Request, user_id: int):
    current_admin = require_admin(request)
    if user_id == current_admin["id"]:
        return error_page("No puedes eliminar tu propio usuario.", "/admin")
    conn = get_conn()
    user_to_delete = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user_to_delete:
        conn.close()
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    if user_to_delete["role"] == "admin":
        conn.close()
        return error_page("No se permite eliminar usuarios admin desde este botón. Primero cambia el rol a client si realmente deseas eliminarlo.", "/admin")
    conn.execute("DELETE FROM file_permissions WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM files WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    client_dir = DATA_DIR / str(user_id)
    if client_dir.exists() and client_dir.is_dir():
        shutil.rmtree(client_dir, ignore_errors=True)
    return RedirectResponse("/admin", status_code=302)


# =============================
# BIBLIOTECA CENTRAL DE ARCHIVOS
# =============================

@app.get("/admin/files", response_class=HTMLResponse)
def admin_files(request: Request):
    require_admin(request)
    file_type = request.query_params.get("file_type", "").strip()
    brand = request.query_params.get("brand", "").strip()
    file_class = request.query_params.get("file_class", "").strip()

    where = []
    params = []
    if file_type:
        where.append("file_type = ?")
        params.append(file_type)
    if brand:
        where.append("brand = ?")
        params.append(brand)
    if file_class:
        where.append("file_class = ?")
        params.append(file_class)
    where_sql = "WHERE " + " AND ".join(where) if where else ""

    conn = get_conn()
    files = conn.execute(f"SELECT * FROM global_files {where_sql} ORDER BY uploaded_at DESC", params).fetchall()
    types = conn.execute("SELECT DISTINCT file_type FROM global_files ORDER BY file_type").fetchall()
    brands = conn.execute("SELECT DISTINCT brand FROM global_files ORDER BY brand").fetchall()
    classes = conn.execute("SELECT DISTINCT file_class FROM global_files ORDER BY file_class").fetchall()
    conn.close()

    def opts(items, selected):
        out = '<option value="">Todos</option>'
        for item in items:
            value = item[0]
            sel = "selected" if value == selected else ""
            out += f'<option value="{esc(value)}" {sel}>{esc(value)}</option>'
        return out

    rows = ""
    for f in files:
        status = '<span class="badge badge-green">Activo</span>' if f["active"] else '<span class="badge badge-red">Inactivo</span>'
        rows += f"""
        <tr>
            <td>{f['id']}</td>
            <td><span class="badge">{esc(f['file_type'])}</span></td>
            <td>{esc(f['brand'])}</td>
            <td>{esc(f['file_class'])}</td>
            <td>{esc(f['original_name'])}</td>
            <td>{status}</td>
            <td>{esc(f['uploaded_at'])}</td>
            <td>
                <div class="actions">
                    <a class="btn btn-green" href="/download/{f['id']}">Descargar</a>
                    <a class="btn btn-purple" href="/admin/files/{f['id']}/permissions">Permisos</a>
                    <a class="btn btn-secondary" href="/admin/files/{f['id']}/edit">Editar</a>
                    <form method="post" action="/admin/files/{f['id']}/delete" onsubmit="return confirm('¿Eliminar archivo de la biblioteca y quitar todos sus permisos?')">
                        <button class="btn btn-red" type="submit">Eliminar</button>
                    </form>
                </div>
            </td>
        </tr>
        """
    if not rows:
        rows = '<tr><td colspan="8" class="muted">No hay archivos cargados.</td></tr>'

    body = f"""
    <div class="card">
        <h2>Biblioteca central de archivos</h2>
        <p class="muted">Sube cada archivo una sola vez y después asigna permisos a los clientes.</p>
        <a class="btn btn-green" href="/admin/files/new">Subir nuevo archivo</a>
        <a class="btn btn-secondary" href="/admin">Regresar</a>
    </div>
    <div class="card">
        <h3>Filtros</h3>
        <form method="get" action="/admin/files">
            <div class="grid">
                <div><label>Tipo</label><select name="file_type">{opts(types, file_type)}</select></div>
                <div><label>Marca</label><select name="brand">{opts(brands, brand)}</select></div>
                <div><label>Clase</label><select name="file_class">{opts(classes, file_class)}</select></div>
            </div>
            <button type="submit">Filtrar</button>
            <a class="btn btn-secondary" href="/admin/files">Limpiar</a>
        </form>
    </div>
    <div class="card">
        <h3>Archivos</h3>
        <table>
            <thead><tr><th>ID</th><th>Tipo</th><th>Marca</th><th>Clase</th><th>Archivo</th><th>Estatus</th><th>Fecha</th><th>Acción</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return page("Biblioteca", body)


@app.get("/admin/files/new", response_class=HTMLResponse)
def new_global_file_form(request: Request):
    require_admin(request)
    body = """
    <div class="card">
        <h2>Subir archivo a biblioteca central</h2>
        <form method="post" action="/admin/files/new" enctype="multipart/form-data">
            <div class="grid">
                <div>
                    <label>Tipo</label>
                    <select name="file_type" required>
                        <option value="ACES">ACES</option>
                        <option value="PIES">PIES</option>
                        <option value="IMAGES">IMAGENES</option>
                        <option value="CSV">CSV</option>
                        <option value="EXCEL">EXCEL</option>
                        <option value="RELEASE_NOTES">NOTAS</option>
                        <option value="OTHER">OTHER</option>
                    </select>
                </div>
                <div><label>Marca</label><input type="text" name="brand" placeholder="Ej. GARANTI, DYNAGEAR, FRAM" required></div>
                <div><label>Clase</label><input type="text" name="file_class" placeholder="Ej. Filtros, Bombas de agua, Full Catalog" required></div>
            </div>
            <label>Archivo</label><input type="file" name="upload" required>
            <button type="submit">Subir archivo</button>
            <a class="btn btn-secondary" href="/admin/files">Regresar</a>
        </form>
    </div>
    """
    return page("Subir archivo", body)


@app.post("/admin/files/new")
def new_global_file(request: Request, file_type: str = Form(...), brand: str = Form(...), file_class: str = Form(...), upload: UploadFile = File(...)):
    require_admin(request)
    safe_name = upload.filename.replace("/", "_").replace("\\", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stored_name = f"{timestamp}_{file_type}_{brand.strip()}_{file_class.strip()}_{safe_name}".replace(" ", "_")
    stored_path = LIBRARY_DIR / stored_name

    with stored_path.open("wb") as buffer:
        shutil.copyfileobj(upload.file, buffer)

    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO global_files (file_type, brand, file_class, original_name, stored_path, active, uploaded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (file_type.strip(), brand.strip(), file_class.strip(), safe_name, str(stored_path), 1, datetime.now().isoformat(timespec="seconds")))
    file_id = cur.lastrowid
    conn.commit()
    conn.close()

    return RedirectResponse(f"/admin/files/{file_id}/permissions", status_code=302)


@app.get("/admin/files/{file_id}/edit", response_class=HTMLResponse)
def edit_global_file_form(request: Request, file_id: int):
    require_admin(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM global_files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    if not f:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    active_yes = "selected" if f["active"] == 1 else ""
    active_no = "selected" if f["active"] == 0 else ""
    body = f"""
    <div class="card">
        <h2>Editar archivo</h2>
        <p class="muted">Archivo físico: {esc(f['original_name'])}</p>
        <form method="post" action="/admin/files/{file_id}/edit">
            <div class="grid">
                <div><label>Tipo</label><input type="text" name="file_type" value="{esc(f['file_type'])}" required></div>
                <div><label>Marca</label><input type="text" name="brand" value="{esc(f['brand'])}" required></div>
                <div><label>Clase</label><input type="text" name="file_class" value="{esc(f['file_class'])}" required></div>
                <div><label>Estatus</label><select name="active"><option value="1" {active_yes}>Activo</option><option value="0" {active_no}>Inactivo</option></select></div>
            </div>
            <button type="submit">Guardar cambios</button>
            <a class="btn btn-secondary" href="/admin/files">Regresar</a>
        </form>
    </div>
    """
    return page("Editar archivo", body)


@app.post("/admin/files/{file_id}/edit")
def edit_global_file(request: Request, file_id: int, file_type: str = Form(...), brand: str = Form(...), file_class: str = Form(...), active: int = Form(...)):
    require_admin(request)
    conn = get_conn()
    conn.execute("UPDATE global_files SET file_type = ?, brand = ?, file_class = ?, active = ? WHERE id = ?", (file_type.strip(), brand.strip(), file_class.strip(), int(active), file_id))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin/files", status_code=302)


@app.post("/admin/files/{file_id}/delete")
def delete_global_file(request: Request, file_id: int):
    require_admin(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM global_files WHERE id = ?", (file_id,)).fetchone()
    if not f:
        conn.close()
        raise HTTPException(status_code=404, detail="Archivo no encontrado")
    path = Path(f["stored_path"])
    if path.exists():
        path.unlink()
    conn.execute("DELETE FROM file_permissions WHERE file_id = ?", (file_id,))
    conn.execute("DELETE FROM global_files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin/files", status_code=302)


# =============================
# PERMISOS
# =============================

@app.get("/admin/files/{file_id}/permissions", response_class=HTMLResponse)
def file_permissions_form(request: Request, file_id: int):
    require_admin(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM global_files WHERE id = ?", (file_id,)).fetchone()
    clients = conn.execute("SELECT * FROM users WHERE role = 'client' ORDER BY company_name").fetchall()
    granted = conn.execute("SELECT user_id FROM file_permissions WHERE file_id = ?", (file_id,)).fetchall()
    conn.close()
    if not f:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    granted_set = {g["user_id"] for g in granted}
    rows = ""
    for c in clients:
        checked = "checked" if c["id"] in granted_set else ""
        rows += f"""
        <tr>
            <td><input type="checkbox" name="client_ids" value="{c['id']}" {checked}></td>
            <td>{esc(c['company_name'])}</td>
            <td>{esc(c['username'])}</td>
            <td>{'Activo' if c['active'] else 'Inactivo'}</td>
        </tr>
        """
    if not rows:
        rows = '<tr><td colspan="4" class="muted">No hay clientes creados.</td></tr>'

    body = f"""
    <div class="card">
        <h2>Asignar permisos por archivo</h2>
        <p><strong>{esc(f['original_name'])}</strong></p>
        <p class="muted">Tipo: {esc(f['file_type'])} | Marca: {esc(f['brand'])} | Clase: {esc(f['file_class'])}</p>
        <form method="post" action="/admin/files/{file_id}/permissions">
            <table>
                <thead><tr><th>Permitir</th><th>Empresa</th><th>Usuario</th><th>Estatus</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
            <br>
            <button type="submit">Guardar permisos</button>
            <a class="btn btn-secondary" href="/admin/files">Regresar</a>
        </form>
    </div>
    """
    return page("Permisos archivo", body)


@app.post("/admin/files/{file_id}/permissions")
async def file_permissions_save(request: Request, file_id: int):
    require_admin(request)
    form = await request.form()
    selected_ids = form.getlist("client_ids")
    selected_ids = [int(x) for x in selected_ids]

    conn = get_conn()
    conn.execute("DELETE FROM file_permissions WHERE file_id = ?", (file_id,))
    for user_id in selected_ids:
        conn.execute("""
            INSERT OR IGNORE INTO file_permissions (file_id, user_id, granted_at)
            VALUES (?, ?, ?)
        """, (file_id, user_id, datetime.now().isoformat(timespec="seconds")))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin/files", status_code=302)


@app.get("/admin/permissions/client/{client_id}", response_class=HTMLResponse)
def client_permissions_form(request: Request, client_id: int):
    require_admin(request)
    conn = get_conn()
    client = conn.execute("SELECT * FROM users WHERE id = ?", (client_id,)).fetchone()
    files = conn.execute("SELECT * FROM global_files ORDER BY brand, file_class, file_type, uploaded_at DESC").fetchall()
    granted = conn.execute("SELECT file_id FROM file_permissions WHERE user_id = ?", (client_id,)).fetchall()
    conn.close()
    if not client:
        raise HTTPException(status_code=404, detail="Cliente no encontrado")

    granted_set = {g["file_id"] for g in granted}
    rows = ""
    for f in files:
        checked = "checked" if f["id"] in granted_set else ""
        rows += f"""
        <tr>
            <td><input type="checkbox" name="file_ids" value="{f['id']}" {checked}></td>
            <td><span class="badge">{esc(f['file_type'])}</span></td>
            <td>{esc(f['brand'])}</td>
            <td>{esc(f['file_class'])}</td>
            <td>{esc(f['original_name'])}</td>
            <td>{'Activo' if f['active'] else 'Inactivo'}</td>
        </tr>
        """
    if not rows:
        rows = '<tr><td colspan="6" class="muted">No hay archivos en biblioteca.</td></tr>'

    body = f"""
    <div class="card">
        <h2>Asignar archivos a cliente</h2>
        <p class="muted">Cliente: <strong>{esc(client['company_name'])}</strong> | Usuario: {esc(client['username'])}</p>
        <form method="post" action="/admin/permissions/client/{client_id}">
            <table>
                <thead><tr><th>Permitir</th><th>Tipo</th><th>Marca</th><th>Clase</th><th>Archivo</th><th>Estatus</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
            <br>
            <button type="submit">Guardar permisos</button>
            <a class="btn btn-secondary" href="/admin">Regresar</a>
        </form>
    </div>
    """
    return page("Permisos cliente", body)


@app.post("/admin/permissions/client/{client_id}")
async def client_permissions_save(request: Request, client_id: int):
    require_admin(request)
    form = await request.form()
    selected_file_ids = [int(x) for x in form.getlist("file_ids")]
    conn = get_conn()
    conn.execute("DELETE FROM file_permissions WHERE user_id = ?", (client_id,))
    for file_id in selected_file_ids:
        conn.execute("INSERT OR IGNORE INTO file_permissions (file_id, user_id, granted_at) VALUES (?, ?, ?)", (file_id, client_id, datetime.now().isoformat(timespec="seconds")))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin", status_code=302)


# =============================
# DESCARGAS
# =============================

@app.get("/download/{file_id}")
def download_file(request: Request, file_id: int):
    user = require_login(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM global_files WHERE id = ?", (file_id,)).fetchone()
    if not f:
        conn.close()
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    if user["role"] != "admin":
        allowed = conn.execute("SELECT id FROM file_permissions WHERE file_id = ? AND user_id = ?", (file_id, user["id"])).fetchone()
        if not allowed or f["active"] != 1:
            conn.close()
            raise HTTPException(status_code=403, detail="No tienes permiso para descargar este archivo")
    conn.close()

    path = Path(f["stored_path"])
    if not path.exists():
        raise HTTPException(status_code=404, detail="El archivo ya no existe físicamente")

    return FileResponse(path=str(path), filename=f["original_name"], media_type="application/octet-stream")


# Ruta anterior para borrar archivos por cliente. Se deja para no romper URLs viejas, pero el nuevo flujo usa /admin/files.
@app.get("/admin/delete-file/{file_id}")
def delete_legacy_file(request: Request, file_id: int):
    require_admin(request)
    conn = get_conn()
    f = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not f:
        conn.close()
        return RedirectResponse("/admin/files", status_code=302)
    client_id = f["user_id"]
    path = Path(f["stored_path"])
    if path.exists():
        path.unlink()
    conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(f"/admin/permissions/client/{client_id}", status_code=302)
