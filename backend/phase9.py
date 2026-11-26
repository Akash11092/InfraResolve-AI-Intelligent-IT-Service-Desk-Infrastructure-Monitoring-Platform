from fastapi import Request, HTTPException

from fastapi.responses import (
    RedirectResponse,
    JSONResponse
)

from pydantic import BaseModel, Field

from backend.phase8 import app, core_app, ROOT

from backend.enrollment import (
    initialize_enrollment,
    create_enrollment,
    redeem_enrollment,
    get_employee_devices
)


VERSION = "9.2.0"

app.version = VERSION

core_app.version = VERSION

initialize_enrollment()


class EnrollmentRequest(BaseModel):

    enrollment_code: str = Field(
        min_length=20,
        max_length=200
    )

    hostname: str = Field(
        min_length=1,
        max_length=100
    )


def require_employee(request):

    user = getattr(
        request.state,
        "user",
        None
    )

    if not user:

        raise HTTPException(
            status_code=401,
            detail="Authentication required"
        )

    if user.get("role", "").lower() != "employee":

        raise HTTPException(
            status_code=403,
            detail="Employee access required"
        )

    return user


@core_app.get("/portal")
async def unified_portal(request: Request):

    user = getattr(
        request.state,
        "user",
        None
    )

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


@core_app.post("/api/employee/enrollment")
async def employee_enrollment(request: Request):

    user = require_employee(request)

    return create_enrollment(
        user["username"]
    )


@core_app.get("/api/employee/devices")
async def employee_devices(request: Request):

    user = require_employee(request)

    return get_employee_devices(
        user["username"]
    )


async def enroll_device(
    payload: EnrollmentRequest
):

    try:

        return redeem_enrollment(
            payload.enrollment_code,
            payload.hostname
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# Register before the existing root mount so the
# standalone monitoring agent can reach this endpoint.

app.add_api_route(
    "/api/agent/enroll",
    enroll_device,
    methods=["POST"]
)

enrollment_route = app.router.routes.pop()

app.router.routes.insert(
    0,
    enrollment_route
)