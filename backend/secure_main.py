import time
import threading
import sqlite3

from contextlib import closing

from fastapi import Request, HTTPException
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse
)

from pydantic import BaseModel, Field

from starlette.middleware.trustedhost import (
    TrustedHostMiddleware
)

from backend.main import (
    app,
    ROOT,
    create_ticket,
    classify_incident,
    audit
)

from backend.auth import (
    initialize_auth,
    authenticate,
    create_session,
    get_session,
    delete_session,
    create_user,
    list_users,
    connect,
    SESSION_DURATION
)


initialize_auth()

app.version = "4.0.0"

COOKIE_NAME = "resolveops_session"

LOGIN_LOCK = threading.Lock()

LOGIN_ATTEMPTS = {}


# ==========================================
# TRUSTED HOST CONFIGURATION
# ==========================================

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[
        "localhost",
        "127.0.0.1",
        "desktop-l9f1lth.tail8032ab.ts.net"
    ]
)


# ==========================================
# REQUEST MODELS
# ==========================================

class LoginRequest(BaseModel):

    username: str = Field(
        min_length=1,
        max_length=80
    )

    password: str = Field(
        min_length=1,
        max_length=128
    )


class UserRequest(BaseModel):

    username: str = Field(
        min_length=1,
        max_length=80
    )

    password: str = Field(
        min_length=12,
        max_length=128
    )

    role: str


class EmployeeIncident(BaseModel):

    title: str = Field(
        min_length=1,
        max_length=200
    )

    evidence: str = Field(
        min_length=1,
        max_length=5000
    )


# ==========================================
# AUTHORIZATION HELPERS
# ==========================================

def current_user(request):

    return request.state.user


def require_admin(request):

    user = current_user(request)

    if user["role"] != "admin":

        raise HTTPException(
            403,
            "Administrator access required"
        )

    return user


# ==========================================
# SECURITY MIDDLEWARE
# ==========================================

@app.middleware("http")
async def security_layer(
    request: Request,
    call_next
):

    path = request.url.path

    method = request.method

    # Reject cross-origin state-changing requests.

    if method not in {"GET", "HEAD", "OPTIONS"}:

        origin = request.headers.get("origin")

        allowed_origin = (
            request.url.scheme + "://" +
            request.headers.get("host", "")
        )

        if origin != allowed_origin:

            return JSONResponse(
                {"detail": "Invalid request origin"},
                status_code=403
            )

    # Public routes that do not require login.

    public_routes = {
        ("GET", "/login"),
        ("POST", "/api/auth/login")
    }

    if (method, path) in public_routes:

        response = await call_next(request)

    else:

        token = request.cookies.get(COOKIE_NAME)

        user = get_session(token)

        if not user:

            if path.startswith("/api/"):

                return JSONResponse(
                    {"detail": "Authentication required"},
                    status_code=401
                )

            return RedirectResponse(
                "/login",
                status_code=303
            )

        request.state.user = user

        role = user["role"]

        # ==================================
        # EMPLOYEE ACCESS - PHASE 9 UPDATED
        # ==================================

        if role == "employee":

            allowed = {

                # Unified portal
                ("GET", "/portal"),

                # Employee dashboard
                ("GET", "/employee"),

                # Authentication
                ("GET", "/api/auth/me"),
                ("POST", "/api/auth/logout"),

                # Employee support tickets
                ("GET", "/api/employee/tickets"),
                ("POST", "/api/employee/tickets"),

                # Phase 9 device enrollment
                ("POST", "/api/employee/enrollment"),

                # Employee-owned devices
                ("GET", "/api/employee/devices")

            }

            if path == "/":

                return RedirectResponse(
                    "/employee",
                    status_code=303
                )

            if (method, path) not in allowed:

                return JSONResponse(
                    {"detail": "Permission denied"},
                    status_code=403
                )

        # ==================================
        # ENGINEER ACCESS
        # ==================================

        elif role == "engineer":

            restricted = (

                path.startswith("/api/admin/")

                or path == "/api/audit"

                or path.endswith("/remediate")

            )

            if restricted:

                return JSONResponse(
                    {
                        "detail":
                        "Administrator access required"
                    },
                    status_code=403
                )

        # ==================================
        # ADMIN ACCESS
        # ==================================

        elif role != "admin":

            return JSONResponse(
                {"detail": "Invalid role"},
                status_code=403
            )

        response = await call_next(request)

    # Security response headers.

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = (
        "nosniff"
    )

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "no-referrer"
    )

    return response


# ==========================================
# LOGIN PAGE
# ==========================================

@app.get("/login", response_class=HTMLResponse)
def login_page():

    return (
        ROOT / "login.html"
    ).read_text(encoding="utf-8")


# ==========================================
# EMPLOYEE PAGE
# ==========================================

@app.get("/employee", response_class=HTMLResponse)
def employee_page():

    return (
        ROOT / "employee.html"
    ).read_text(encoding="utf-8")


# ==========================================
# LOGIN API
# ==========================================

@app.post("/api/auth/login")
def login(
    data: LoginRequest,
    request: Request
):

    username = data.username.strip().lower()

    ip = (
        request.client.host
        if request.client
        else "unknown"
    )

    now = time.monotonic()

    # Basic local rate limiting.

    with LOGIN_LOCK:

        expired = [

            key

            for key, value in LOGIN_ATTEMPTS.items()

            if now - value[0] >= 60

        ]

        for key in expired:

            LOGIN_ATTEMPTS.pop(key, None)

        start, count = LOGIN_ATTEMPTS.get(
            ip,
            (now, 0)
        )

        if count >= 10:

            raise HTTPException(
                429,
                "Too many attempts. "
                "Try again in one minute."
            )

        LOGIN_ATTEMPTS[ip] = (
            start,
            count + 1
        )

    user = authenticate(
        username,
        data.password
    )

    if not user:

        raise HTTPException(
            401,
            "Invalid username or password"
        )

    old_token = request.cookies.get(COOKIE_NAME)

    delete_session(old_token)

    token = create_session(user["id"])

    audit(
        "AUTH",
        "Successful login: " + user["username"]
    )

    response = JSONResponse({

        "message": "Login successful",

        "role": user["role"],

        "redirect": (
            "/employee"
            if user["role"] == "employee"
            else "/"
        )

    })

    response.set_cookie(

        key=COOKIE_NAME,

        value=token,

        httponly=True,

        samesite="strict",

        secure=request.url.scheme == "https",

        max_age=SESSION_DURATION,

        path="/"

    )

    return response


# ==========================================
# CURRENT USER PROFILE
# ==========================================

@app.get("/api/auth/me")
def profile(request: Request):

    return current_user(request)


# ==========================================
# LOGOUT API
# ==========================================

@app.post("/api/auth/logout")
def logout(request: Request):

    user = current_user(request)

    delete_session(
        request.cookies.get(COOKIE_NAME)
    )

    audit(
        "AUTH",
        "Logout: " + user["username"]
    )

    response = JSONResponse({

        "message": "Logged out"

    })

    response.delete_cookie(
        COOKIE_NAME,
        path="/"
    )

    return response


# ==========================================
# ADMIN - LIST USERS
# ==========================================

@app.get("/api/admin/users")
def users(request: Request):

    require_admin(request)

    return list_users()


# ==========================================
# ADMIN - CREATE USER
# ==========================================

@app.post("/api/admin/users")
def add_user(
    data: UserRequest,
    request: Request
):

    admin = require_admin(request)

    try:

        create_user(
            data.username,
            data.password,
            data.role
        )

    except sqlite3.IntegrityError:

        raise HTTPException(
            409,
            "Username already exists"
        )

    except ValueError as error:

        raise HTTPException(
            400,
            str(error)
        )

    audit(

        "AUTH",

        admin["username"] +

        " created user " +

        data.username

    )

    return {

        "message": "User created successfully"

    }


# ==========================================
# EMPLOYEE - VIEW OWN TICKETS
# ==========================================

@app.get("/api/employee/tickets")
def employee_tickets(request: Request):

    user = current_user(request)

    with closing(connect()) as conn:

        rows = conn.execute("""

            SELECT

                tickets.id,

                tickets.title,

                tickets.kind,

                tickets.priority,

                tickets.status,

                tickets.created,

                tickets.due,

                tickets.resolution

            FROM tickets

            JOIN ticket_owners

            ON tickets.id = ticket_owners.ticket_id

            WHERE ticket_owners.user_id = ?

            ORDER BY tickets.created DESC

        """, (

            user["id"],

        )).fetchall()

    return [dict(row) for row in rows]


# ==========================================
# EMPLOYEE - CREATE SUPPORT TICKET
# ==========================================

@app.post("/api/employee/tickets")
def employee_report(
    data: EmployeeIncident,
    request: Request
):

    user = current_user(request)

    title = data.title.strip()

    evidence = data.evidence.strip()

    if not title or not evidence:

        raise HTTPException(
            400,
            "Title and symptoms are required"
        )

    kind = classify_incident(
        title,
        evidence
    )

    ticket_id = create_ticket(

        kind,

        title,

        evidence,

        priority="Medium",

        deduplicate=False

    )

    with closing(connect()) as conn, conn:

        conn.execute("""

            INSERT INTO ticket_owners

            VALUES (?, ?)

        """, (

            ticket_id,

            user["id"]

        ))

    audit(

        ticket_id,

        "Reported by " + user["username"]

    )

    return {

        "message": "Incident created",

        "incident_id": ticket_id,

        "category": kind

    }

class ResolveTicketRequest(BaseModel):
    resolution: str = Field(min_length=1, max_length=1000)


@app.post("/api/admin/tickets/{ticket_id}/resolve")
def resolve_ticket(ticket_id: str, data: ResolveTicketRequest, request: Request):
    admin = require_admin(request)
    resolution = data.resolution.strip()
    if not resolution:
        raise HTTPException(400, "Enter a resolution note")

    with closing(connect()) as conn, conn:
        updated = conn.execute(
            """
            UPDATE tickets
            SET status = 'Resolved', resolution = ?
            WHERE id = ? AND status != 'Resolved'
            """,
            (resolution, ticket_id),
        )

        if updated.rowcount == 0:
            ticket = conn.execute(
                "SELECT id FROM tickets WHERE id = ?", (ticket_id,)
            ).fetchone()
            if ticket is None:
                raise HTTPException(404, "Ticket not found")
        else:
            conn.execute(
                "INSERT INTO audit (ticket, action, ts) VALUES (?, ?, ?)",
                (ticket_id, f"Manually resolved by {admin['username']}", time.time()),
            )

    return {"incident_id": ticket_id, "status": "Resolved"}
