
from fastapi import Request
from fastapi.responses import HTMLResponse

from backend.phase5 import app, ROOT


NAVIGATION = """
<script>

async function initializePortal() {

    try {

        const response = await fetch(
            "/api/auth/me",
            {cache: "no-store"}
        );

        if (response.status === 401) {

            location.href = "/login";
            return;
        }

        if (!response.ok) return;

        const user = await response.json();

        const navigation =
            document.createElement("div");

        navigation.style.cssText =
            "background:#141e30;" +
            "padding:15px 5%;" +
            "display:flex;" +
            "align-items:center;" +
            "gap:10px;" +
            "flex-wrap:wrap;" +
            "border-bottom:1px solid #334155;";

        const profile =
            document.createElement("span");

        profile.textContent =
            user.username + " | " +
            user.role.toUpperCase();

        profile.style.marginRight = "auto";

        navigation.appendChild(profile);


        function addButton(label, handler) {

            const button =
                document.createElement("button");

            button.textContent = label;
            button.onclick = handler;

            navigation.appendChild(button);
        }


        addButton(
            "Dashboard",
            () => location.href = "/"
        );


        addButton(
            "Analytics",
            () => location.href = "/analytics"
        );


        if (user.role === "admin") {

            addButton(
                "User Management",
                () => location.href = "/admin"
            );

        } else {

            const style =
                document.createElement("style");

            style.textContent =
                "button[data-admin-only='true']" +
                "{display:none!important}";

            document.head.appendChild(style);


            function hideAdminButtons() {

                document.querySelectorAll("button")
                    .forEach(button => {

                        const text =
                            button.textContent.trim();

                        if (
                            text === "Audit History" ||
                            text === "Approve DNS Flush"
                        ) {

                            button.dataset.adminOnly =
                                "true";
                        }
                    });
            }

            hideAdminButtons();

            new MutationObserver(hideAdminButtons)
                .observe(document.body, {
                    childList: true,
                    subtree: true
                });
        }


        addButton("Logout", async () => {

            try {

                const result = await fetch(
                    "/api/auth/logout",
                    {
                        method: "POST",

                        headers: {
                            "Content-Type":
                                "application/json"
                        },

                        body: "{}"
                    }
                );

                if (
                    result.ok ||
                    result.status === 401
                ) {

                    location.href = "/login";

                } else {

                    alert("Logout failed.");
                }

            } catch (error) {

                alert(error.message);
            }
        });


        document.body.prepend(navigation);

        const version =
            document.getElementById(
                "backendVersion"
            );

        if (version) {

            version.textContent =
                "Backend version: 5.0.0";
        }

    } catch (error) {

        console.error(error);
    }
}


initializePortal();


setInterval(async () => {

    try {

        const response = await fetch(
            "/api/auth/me",
            {cache: "no-store"}
        );

        if (response.status === 401) {

            location.href = "/login";
        }

    } catch (error) {

        console.error(error);
    }

}, 15000);

</script>
"""


@app.middleware("http")
async def portal_navigation(
    request: Request,
    call_next
):

    response = await call_next(request)

    if (
        request.url.path != "/" or
        request.method != "GET" or
        response.status_code != 200
    ):

        return response

    content_type = response.headers.get(
        "content-type", ""
    )

    if "text/html" not in content_type:

        return response

    html = (
        ROOT / "dashboard.html"
    ).read_text(encoding="utf-8")

    html = html.replace(
        "</body>",
        NAVIGATION + "</body>"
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
