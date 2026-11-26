
import threading

from fastapi import Request, HTTPException

from fastapi.responses import HTMLResponse

from pydantic import BaseModel, Field

from backend.portal import app, ROOT

from backend.main import audit

from backend.agent import (
    initialize_agent,
    run_agent,
    agent_history,
    get_agent_report
)

from backend.rag_engine import (
    rebuild_index,
    index_status
)


initialize_agent()

app.version = "6.0.0"

AGENT_LOCK = threading.Lock()


class AgentRequest(BaseModel):

    query: str = Field(
        min_length=3,
        max_length=2000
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


@app.get(
    "/agent",
    response_class=HTMLResponse
)
def agent_page(request: Request):

    require_support(request)

    return (
        ROOT / "agent.html"
    ).read_text(
        encoding="utf-8"
    )


@app.post("/api/agent/investigate")
def investigate(
    data: AgentRequest,
    request: Request
):

    user = require_support(request)

    query = data.query.strip()

    if len(query) < 3:

        raise HTTPException(
            400,
            "Enter a technical problem"
        )

    if not AGENT_LOCK.acquire(
        blocking=False
    ):

        raise HTTPException(
            409,
            "Another investigation is running"
        )

    try:

        report = run_agent(

            query,

            user["username"]
        )

        audit(

            "AGENT",

            user["username"] +
            " completed investigation " +
            str(report["run_id"])
        )

        return report

    finally:

        AGENT_LOCK.release()


@app.get("/api/agent/history")
def history(request: Request):

    require_support(request)

    return agent_history()


@app.get("/api/agent/history/{run_id}")
def report(
    run_id: int,
    request: Request
):

    require_support(request)

    result = get_agent_report(
        run_id
    )

    if result is None:

        raise HTTPException(
            404,
            "Investigation not found"
        )

    return result


@app.get("/api/agent/knowledge")
def knowledge(request: Request):

    require_support(request)

    return index_status()


@app.post("/api/agent/reindex")
def reindex(request: Request):

    user = request.state.user

    if user["role"] != "admin":

        raise HTTPException(
            403,
            "Administrator access required"
        )

    result = rebuild_index()

    audit(

        "AGENT",

        user["username"] +
        " rebuilt knowledge index"
    )

    return result


@app.middleware("http")
async def agent_navigation(
    request: Request,
    call_next
):

    response = await call_next(
        request
    )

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
        <button onclick="location.href='/agent'">
            AI Troubleshooting Agent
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
