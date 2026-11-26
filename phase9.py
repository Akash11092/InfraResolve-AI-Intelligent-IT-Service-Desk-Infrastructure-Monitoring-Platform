from fastapi import Request
from fastapi.responses import RedirectResponse, JSONResponse
from backend.phase8 import app, core_app, ROOT

VERSION = "9.1.0"

app.version = VERSION
core_app.version = VERSION


@core_app.get("/portal")
async def unified_portal(request: Request):

    user = getattr(request.state, "user", None)

    if not user:
        return RedirectResponse(
            url="/login",
            status_code=303
        )

    role = user.get("role", "").lower()

    if role == "employee":
        return RedirectResponse(
            url="/employee",
            status_code=303
        )

    if role in ("admin", "engineer"):
        return RedirectResponse(
            url="/",
            status_code=303
        )

    return JSONResponse(
        status_code=403,
        content={"detail": "Invalid user role"}
    )