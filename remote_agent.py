
import os
import time
import socket
import platform
import getpass

from pathlib import Path
from urllib.parse import urlparse

import psutil
import requests


INTERVAL = 15


def get_configuration():

    server = os.getenv(
        "RESOLVEOPS_SERVER",
        ""
    ).strip()

    device_id = os.getenv(
        "RESOLVEOPS_DEVICE_ID",
        ""
    ).strip()

    token = os.getenv(
        "RESOLVEOPS_DEVICE_TOKEN",
        ""
    ).strip()

    if not server:

        server = input(

            "ResolveOps server URL "
            "[http://127.0.0.1:8001]: "

        ).strip()

        if not server:

            server = "http://127.0.0.1:8001"

    if not device_id:

        device_id = input(
            "Device ID: "
        ).strip()

    if not token:

        token = getpass.getpass(
            "Device token: "
        ).strip()

    parsed = urlparse(server)

    if parsed.scheme not in {
        "http",
        "https"
    }:

        raise ValueError(
            "Invalid server URL"
        )

    if not parsed.hostname:

        raise ValueError(
            "Server hostname is missing"
        )

    if (

        parsed.scheme != "https"

        and parsed.hostname not in {
            "127.0.0.1",
            "localhost",
            "::1"
        }

    ):

        raise ValueError(

            "Remote connections require HTTPS. "
            "HTTP is allowed only for local testing."

        )

    if not device_id or not token:

        raise ValueError(
            "Device credentials are required"
        )

    return (

        server.rstrip("/"),

        device_id,

        token

    )


def collect_metrics(device_id):

    drive = Path.home().anchor

    return {

        "device_id": device_id,

        "hostname": socket.gethostname(),

        "os": platform.system() +
              " " +
              platform.release(),

        "cpu": psutil.cpu_percent(
            interval=1
        ),

        "ram": psutil.virtual_memory().percent,

        "disk": psutil.disk_usage(
            drive
        ).percent,

        "uptime": round(

            (
                time.time() -
                psutil.boot_time()
            ) / 3600,

            2

        )
    }


def main():

    print("=" * 55)

    print("ResolveOps AI - Remote Monitoring Agent")

    print("=" * 55)

    server, device_id, token = (
        get_configuration()
    )

    endpoint = (
        server + "/api/agent/heartbeat"
    )

    headers = {

        "Authorization":
            "Bearer " + token,

        "Content-Type":
            "application/json"
    }

    print("Server:", server)

    print("Device:", device_id)

    print("Heartbeat interval:", INTERVAL)

    print("Press Ctrl+C to stop.")

    delay = INTERVAL

    with requests.Session() as session:

        while True:

            try:

                metrics = collect_metrics(
                    device_id
                )

                response = session.post(

                    endpoint,

                    json=metrics,

                    headers=headers,

                    timeout=10,

                    allow_redirects=False

                )

                timestamp = time.strftime(
                    "%H:%M:%S"
                )

                if response.status_code == 200:

                    print(

                        f"[{timestamp}] "
                        f"Heartbeat accepted | "
                        f"CPU: {metrics['cpu']}% | "
                        f"RAM: {metrics['ram']}% | "
                        f"DISK: {metrics['disk']}%"

                    )

                    delay = INTERVAL

                elif response.status_code in {
                    401,
                    403
                }:

                    print(
                        "Authentication rejected. "
                        "Check device credentials."
                    )

                    break

                else:

                    print(

                        "Server returned:",

                        response.status_code

                    )

                    delay = min(
                        delay * 2,
                        120
                    )

            except requests.RequestException:

                print(
                    "Server unavailable. "
                    "Retrying automatically."
                )

                delay = min(
                    delay * 2,
                    120
                )

            time.sleep(delay)


if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print("\nMonitoring agent stopped.")

    except ValueError as error:

        print("Configuration error:", error)
