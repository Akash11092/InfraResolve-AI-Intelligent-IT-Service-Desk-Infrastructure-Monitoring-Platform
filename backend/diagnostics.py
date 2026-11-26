
import os
import json
import time
import socket
import platform
import subprocess
from pathlib import Path

import psutil
import requests


def system_metrics():

    drive = Path.home().anchor

    return {
        "cpu": psutil.cpu_percent(interval=0.5),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage(drive).percent,
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "processes": len(psutil.pids()),
        "uptime": round(
            (time.time() - psutil.boot_time()) / 3600, 2
        )
    }


def network_diagnostics():

    host = os.getenv("MONITOR_HOST", "example.com")
    url = os.getenv(
        "MONITOR_URL", "https://example.com"
    )

    result = {
        "host": host,
        "url": url,
        "dns": None,
        "tcp443": False,
        "http": None,
        "response_ms": None,
        "errors": []
    }

    try:
        result["dns"] = socket.gethostbyname(host)

    except OSError as e:
        result["errors"].append("DNS: " + str(e))

    try:
        with socket.create_connection(
            (host, 443), timeout=4
        ):
            result["tcp443"] = True

    except OSError as e:
        result["errors"].append("TCP: " + str(e))

    try:
        start = time.monotonic()

        response = requests.get(
            url, timeout=5, stream=True
        )

        result["http"] = response.status_code

        result["response_ms"] = round(
            (time.monotonic() - start) * 1000, 2
        )

        response.close()

    except requests.RequestException as e:
        result["errors"].append("HTTP: " + str(e))

    return result


def top_processes(sort_by="memory", limit=10):

    processes = []

    for process in psutil.process_iter():

        try:
            process.cpu_percent(None)

        except (psutil.Error, OSError):
            continue

    time.sleep(0.5)

    for process in psutil.process_iter():

        try:
            processes.append({
                "pid": process.pid,
                "name": process.name(),
                "memory_percent": round(
                    process.memory_percent(), 2
                ),
                "cpu_percent": process.cpu_percent(None)
            })

        except (psutil.Error, OSError):
            continue

    key = (
        "cpu_percent"
        if sort_by == "cpu"
        else "memory_percent"
    )

    processes.sort(
        key=lambda item: item[key],
        reverse=True
    )

    return processes[:limit]


def disk_investigation():

    home = Path.home()
    drive = home.anchor
    disk = psutil.disk_usage(drive)

    folders = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        home / "Videos",
        home / "Pictures"
    ]

    results = []
    large_files = []
    deadline = time.monotonic() + 15
    scan_errors = 0

    for folder in folders:

        if not folder.exists():
            continue

        total = 0
        count = 0
        complete = True

        for root, dirs, files in os.walk(
            folder, followlinks=False
        ):

            if time.monotonic() >= deadline:
                complete = False
                break

            dirs[:] = [
                d for d in dirs
                if not os.path.islink(
                    os.path.join(root, d)
                )
                and not os.path.isjunction(
                    os.path.join(root, d)
                )
            ]

            for file in files:

                if time.monotonic() >= deadline:
                    complete = False
                    break

                path = os.path.join(root, file)

                try:

                    if os.path.islink(path):
                        continue

                    size = os.path.getsize(path)

                    total += size
                    count += 1

                    if size >= 100 * 1024 * 1024:

                        large_files.append({
                            "file": path,
                            "size_mb": round(
                                size / (1024 ** 2), 2
                            )
                        })

                        large_files.sort(
                            key=lambda x: x["size_mb"],
                            reverse=True
                        )

                        large_files = large_files[:10]

                except OSError:
                    scan_errors += 1

            if not complete:
                break

        results.append({
            "folder": str(folder),
            "size_gb": round(
                total / (1024 ** 3), 3
            ),
            "files": count,
            "scan_complete": complete
        })

    results.sort(
        key=lambda x: x["size_gb"],
        reverse=True
    )

    return {
        "drive": drive,
        "total_gb": round(
            disk.total / (1024 ** 3), 2
        ),
        "used_gb": round(
            disk.used / (1024 ** 3), 2
        ),
        "free_gb": round(
            disk.free / (1024 ** 3), 2
        ),
        "usage_percent": disk.percent,
        "largest_folders": results,
        "large_files": large_files,
        "scan_errors": scan_errors,
        "scan_scope": "Selected personal folders only",
        "recommendation": (
            "Review large files and move or remove "
            "only files you no longer require."
        )
    }


def windows_services():

    if platform.system() != "Windows":
        return {"error": "Windows required"}

    service_names = [
        "Spooler",
        "Dnscache",
        "Dhcp",
        "WlanSvc",
        "wuauserv",
        "EventLog",
        "Winmgmt"
    ]

    results = []

    for name in service_names:

        try:

            service = psutil.win_service_get(name)
            data = service.as_dict()

            results.append({
                "name": name,
                "display_name": data["display_name"],
                "status": data["status"],
                "startup_type": data["start_type"]
            })

        except (psutil.Error, OSError) as e:

            results.append({
                "name": name,
                "error": str(e)
            })

    return results


def windows_event_logs():

    if platform.system() != "Windows":
        return {"error": "Windows required"}

    command = """
    $ErrorActionPreference = 'Stop'

    $events = Get-WinEvent -FilterHashtable @{
        LogName = 'System'
        Level = 1,2
        StartTime = (Get-Date).AddDays(-7)
    } -MaxEvents 20 -ErrorAction SilentlyContinue

    @($events | Select-Object `
        TimeCreated, Id, ProviderName, `
        LevelDisplayName, Message) |
        ConvertTo-Json -Depth 3
    """

    try:

        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:
            return {
                "error": result.stderr.strip()
            }

        if result.stderr.strip():
            return {
                "error": result.stderr.strip()
            }

        data = json.loads(
            result.stdout.strip() or "[]"
        )

        if isinstance(data, dict):
            return [data]

        return data or []

    except (
        OSError,
        ValueError,
        subprocess.TimeoutExpired
    ) as e:

        return {"error": str(e)}


def flush_dns():

    if platform.system() != "Windows":
        return {
            "success": False,
            "error": "Windows required"
        }

    try:

        result = subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            text=True,
            timeout=15
        )

        return {
            "success": result.returncode == 0,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except (
        OSError,
        subprocess.TimeoutExpired
    ) as e:

        return {
            "success": False,
            "error": str(e)
        }
