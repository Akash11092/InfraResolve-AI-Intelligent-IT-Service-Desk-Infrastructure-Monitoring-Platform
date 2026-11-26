
import threading
import time

from contextlib import asynccontextmanager

from fastapi import (
    FastAPI,
    Request,
    HTTPException,
    Header,
    Query
)

from fastapi.responses import (
    HTMLResponse,
    JSONResponse
)

from pydantic import BaseModel, Field

from backend.phase6 import app as core_app, ROOT

from backend.main import audit

from backend.devices import (
    initialize_devices,
    register_device,
    authenticate_device,
    save_heartbeat,
    list_devices,
    device_history,
    list_device_incidents,
    disable_device,
    check_offline_devices
)


initialize_devices()

core_app.version = "7.0.0"

RATE_LOCK = threading.Lock()

LAST_REQUEST = {}


class RegisterRequest(BaseModel):

    name: str = Field(
        min_length=1,
        max_length=100
    )


class HeartbeatRequest(BaseModel):

    device_id: str = Field(
        min_length=5,
        max_length=100
    )

    hostname: str = Field(
        min_length=1,
        max_length=255
    )

    os: str = Field(
        min_length=1,
        max_length=255
    )

    cpu: float = Field(
        ge=0,
        le=100,
        allow_inf_nan=False
    )

    ram: float = Field(
        ge=0,
        le=100,
        allow_inf_nan=False
    )

    disk: float = Field(
        ge=0,
        le=100,
        allow_inf_nan=False
    )

    uptime: float = Field(
        ge=0,
        allow_inf_nan=False
    )


def require_support(request):

    user = request.state.user

    if user["role"] not in {
        "admin",
        "engineer"
    }:

        raise HTTPException(
            403,
            "Support access required"
        )

    return user


def require_admin(request):

    user = request.state.user

    if user["role"] != "admin":

        raise HTTPException(
            403,
            "Administrator access required"
        )

    return user


@core_app.get(
    "/devices",
    response_class=HTMLResponse
)
def devices_page(request: Request):

    require_support(request)

    return (
        ROOT / "devices.html"
    ).read_text(encoding="utf-8")


@core_app.get("/api/devices")
def devices(request: Request):

    require_support(request)

    return list_devices()


@core_app.post("/api/devices/register")
def register(
    data: RegisterRequest,
    request: Request
):

    user = require_admin(request)

    try:

        result = register_device(
            data.name
        )

    except ValueError as error:

        raise HTTPException(
            400,
            str(error)
        )

    audit(

        "DEVICE",

        user["username"] +
        " registered " +
        result["device_id"]

    )

    return result


@core_app.get("/api/devices/incidents")
def incidents(request: Request):

    require_support(request)

    return list_device_incidents()


@core_app.get(
    "/api/devices/{device_id}/history"
)
def history(
    device_id: str,
    request: Request,
    hours: int = Query(
        24,
        ge=1,
        le=720
    )
):

    require_support(request)

    return device_history(
        device_id,
        hours
    )


@core_app.post(
    "/api/devices/{device_id}/disable"
)
def disable(
    device_id: str,
    request: Request
):

    user = require_admin(request)

    if not disable_device(device_id):

        raise HTTPException(
            404,
            "Active device not found"
        )

    audit(

        "DEVICE",

        user["username"] +
        " disabled " +
        device_id

    )

    return {
        "message": "Device disabled"
    }


def offline_worker(stop_event):

    while not stop_event.is_set():

        try:

            check_offline_devices()

        except Exception as error:

            print(
                "Device monitoring error:",
                error
            )

        stop_event.wait(10)


@asynccontextmanager
async def lifespan(application):

    stop_event = threading.Event()

    async with core_app.router.lifespan_context(
        core_app
    ):

        worker = threading.Thread(

            target=offline_worker,

            args=(stop_event,),

            daemon=True

        )

        worker.start()

        try:

            yield

        finally:

            stop_event.set()

            worker.join(timeout=5)


app = FastAPI(

    title="ResolveOps AI",

    version="7.0.0",

    lifespan=lifespan,

    docs_url=None,

    redoc_url=None,

    openapi_url=None

)


@app.post("/api/agent/heartbeat")
def heartbeat(
    data: HeartbeatRequest,

    authorization: str = Header(
        default=""
    )
):

    if not authorization.startswith(
        "Bearer "
    ):

        raise HTTPException(
            401,
            "Device token required"
        )

    token = authorization[7:].strip()

    if not authenticate_device(

        data.device_id,

        token

    ):

        raise HTTPException(
            401,
            "Invalid device credentials"
        )

    now = time.monotonic()

    with RATE_LOCK:

        previous = LAST_REQUEST.get(
            data.device_id,
            0
        )

        if now - previous < 5:

            raise HTTPException(
                429,
                "Heartbeat rate limit exceeded"
            )

        LAST_REQUEST[data.device_id] = now

    saved = save_heartbeat(

        data.device_id,

        data.model_dump()

    )

    if not saved:

        raise HTTPException(
            403,
            "Device is disabled"
        )

    return {

        "status": "accepted",

        "device_id": data.device_id,

        "server_time": time.time()

    }


@app.middleware("http")
async def device_navigation(
    request: Request,
    call_next
):

    response = await call_next(request)

    if (

        request.url.path != "/"

        or request.method != "GET"

        or response.status_code != 200

        or "text/html" not in
        response.headers.get(
            "content-type", ""
        )

    ):

        return response

    chunks = []

    async for chunk in response.body_iterator:

        if isinstance(chunk, str):

            chunk = chunk.encode("utf-8")

        chunks.append(chunk)

    html = b"".join(chunks).decode("utf-8")

    navigation = """

    <div style="
        padding:12px 5%;
        background:#141e30;
        border-bottom:1px solid #334155;
    ">

        <button onclick="location.href='/devices'">

            Connected Devices

        </button>

    </div>

    """

    html = html.replace(

        "</header>",

        "</header>" + navigation,

        1

    )

    headers = {

        key: value

        for key, value in response.headers.items()

        if key.lower() not in {

            "content-length",

            "content-type"

        }

    }

    return HTMLResponse(
        html,
        headers=headers
    )


# The heartbeat route must be registered
# before mounting the existing application.

app.mount("/", core_app)
