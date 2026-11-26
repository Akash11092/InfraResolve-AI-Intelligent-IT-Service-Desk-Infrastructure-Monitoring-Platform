
import os
import json
import requests

from backend.diagnostics import (
    system_metrics,
    network_diagnostics,
    disk_investigation,
    top_processes,
    windows_services,
    windows_event_logs
)


KNOWLEDGE_BASE = {

    "disk": {
        "category": "Storage Management",
        "cause": (
            "Insufficient available storage or "
            "large accumulated files."
        ),
        "steps": [
            "Check available disk capacity.",
            "Investigate large personal folders.",
            "Review large files and application caches.",
            "Move or remove only approved files.",
            "Verify disk utilization after cleanup."
        ]
    },

    "cpu": {
        "category": "Performance Management",
        "cause": (
            "CPU-intensive processes or "
            "excessive background workloads."
        ),
        "steps": [
            "Identify high CPU processes.",
            "Check whether the workload is expected.",
            "Review recent application changes.",
            "Close unnecessary user applications safely.",
            "Verify CPU utilization."
        ]
    },

    "ram": {
        "category": "Memory Management",
        "cause": (
            "Memory-intensive applications or "
            "possible memory pressure."
        ),
        "steps": [
            "Identify high memory processes.",
            "Check application memory consumption.",
            "Investigate potential memory leaks.",
            "Close unnecessary applications safely.",
            "Verify available memory."
        ]
    },

    "dns": {
        "category": "Network Support",
        "cause": (
            "DNS resolution failure, configuration "
            "problem or upstream DNS issue."
        ),
        "steps": [
            "Verify network connectivity.",
            "Check configured DNS settings.",
            "Test hostname resolution.",
            "Flush DNS cache only with approval.",
            "Repeat the DNS resolution test."
        ]
    },

    "tcp": {
        "category": "Network Connectivity",
        "cause": (
            "Network path, firewall or "
            "remote service connectivity problem."
        ),
        "steps": [
            "Check local network connectivity.",
            "Verify DNS resolution.",
            "Test remote TCP connectivity.",
            "Review authorized firewall settings.",
            "Repeat the connectivity test."
        ]
    },

    "http": {
        "category": "Application Support",
        "cause": (
            "Remote application failure, connectivity "
            "problem or upstream dependency issue."
        ),
        "steps": [
            "Check HTTP response status.",
            "Verify DNS and TCP connectivity.",
            "Review application and server logs.",
            "Investigate upstream dependencies.",
            "Verify application availability."
        ]
    },

    "service": {
        "category": "Windows Administration",
        "cause": (
            "Possible Windows service or "
            "service dependency problem."
        ),
        "steps": [
            "Identify the affected service.",
            "Check service status and startup type.",
            "Review Windows Event Logs.",
            "Investigate service dependencies.",
            "Confirm service health."
        ]
    },

    "general": {
        "category": "General IT Support",
        "cause": "Further investigation required.",
        "steps": [
            "Collect incident symptoms.",
            "Check infrastructure health.",
            "Review relevant logs.",
            "Identify affected components.",
            "Verify the issue after corrective action."
        ]
    }
}


def classify_incident(title, evidence):

    text = (title + " " + evidence).lower()

    keywords = {

        "disk": [
            "disk", "storage", "drive full",
            "no space", "disk full"
        ],

        "cpu": [
            "cpu", "processor", "high cpu"
        ],

        "ram": [
            "ram", "memory", "out of memory"
        ],

        "dns": [
            "dns", "hostname resolution",
            "name resolution"
        ],

        "http": [
            "http", "website", "503",
            "502", "500", "404"
        ],

        "tcp": [
            "network", "internet",
            "connection", "tcp", "wifi"
        ],

        "service": [
            "service", "spooler",
            "windows update", "printer"
        ]
    }

    scores = {
        kind: sum(
            word in text for word in words
        )
        for kind, words in keywords.items()
    }

    best = max(scores, key=scores.get)

    return best if scores[best] > 0 else "general"


def collect_evidence(kind):

    if kind == "disk":
        return disk_investigation()

    if kind == "cpu":
        return {
            "metrics": system_metrics(),
            "processes": top_processes("cpu")
        }

    if kind == "ram":
        return {
            "metrics": system_metrics(),
            "processes": top_processes("memory")
        }

    if kind in ["dns", "tcp", "http"]:
        return network_diagnostics()

    if kind == "service":
        return {
            "services": windows_services(),
            "event_logs": windows_event_logs()
        }

    return {
        "metrics": system_metrics(),
        "network": network_diagnostics()
    }


def evaluate_evidence(kind, evidence):

    if kind == "disk":

        usage = evidence["usage_percent"]

        threshold = float(
            os.getenv("DISK_THRESHOLD", "90")
        )

        return {
            "issue_confirmed": usage >= threshold,
            "finding": f"Disk utilization is {usage}%.",
            "free_gb": evidence["free_gb"]
        }

    if kind in ["cpu", "ram"]:

        usage = evidence["metrics"][kind]

        threshold = float(
            os.getenv(
                kind.upper() + "_THRESHOLD", "85"
            )
        )

        return {
            "issue_confirmed": usage >= threshold,
            "finding": (
                f"{kind.upper()} utilization is {usage}%."
            )
        }

    if kind == "dns":

        return {
            "issue_confirmed": not bool(
                evidence["dns"]
            ),
            "finding": (
                "DNS resolution succeeded."
                if evidence["dns"]
                else "DNS resolution failed."
            )
        }

    if kind == "tcp":

        return {
            "issue_confirmed": not evidence["tcp443"],
            "finding": (
                "TCP port 443 is reachable."
                if evidence["tcp443"]
                else "TCP port 443 is unreachable."
            )
        }

    if kind == "http":

        code = evidence["http"]

        healthy = (
            isinstance(code, int)
            and 200 <= code < 400
        )

        return {
            "issue_confirmed": not healthy,
            "finding": f"HTTP response: {code}"
        }

    return {
        "issue_confirmed": None,
        "finding": (
            "Collected evidence requires manual review."
        )
    }


def ai_recommendation(kind, finding):

    key = os.getenv("OPENAI_API_KEY", "").strip()

    if not key:

        return {
            "mode": "Offline Knowledge Base",
            "analysis": KNOWLEDGE_BASE.get(
                kind, KNOWLEDGE_BASE["general"]
            )["cause"]
        }

    # Send only a limited diagnostic summary.
    # Do not send file paths, event logs or credentials.

    safe_data = {
        "incident_type": kind,
        "diagnostic_finding": finding
    }

    try:

        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json"
            },
            json={
                "model": os.getenv(
                    "OPENAI_MODEL", "gpt-4o-mini"
                ),
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are an IT support analyst. "
                            "Use only supplied evidence. "
                            "Separate confirmed findings "
                            "from possible root causes. "
                            "Do not claim repairs were "
                            "performed. Recommend safe, "
                            "non-destructive actions. "
                            "Do not invent diagnostic data."
                        )
                    },
                    {
                        "role": "user",
                        "content": json.dumps(safe_data)
                    }
                ],
                "max_tokens": 500
            },
            timeout=25
        )

        response.raise_for_status()

        answer = response.json()[
            "choices"
        ][0]["message"]["content"]

        return {
            "mode": "OpenAI Assisted Analysis",
            "analysis": answer
        }

    except (
        requests.RequestException,
        KeyError,
        IndexError,
        ValueError
    ):

        return {
            "mode": "Offline Fallback",
            "analysis": KNOWLEDGE_BASE.get(
                kind, KNOWLEDGE_BASE["general"]
            )["cause"],
            "note": "External AI service unavailable."
        }


def investigate(ticket):

    kind = ticket["kind"]

    if kind not in KNOWLEDGE_BASE:
        kind = "general"

    evidence = collect_evidence(kind)

    finding = evaluate_evidence(kind, evidence)

    knowledge = KNOWLEDGE_BASE[kind]

    ai = ai_recommendation(kind, finding)

    return {
        "incident_id": ticket["id"],
        "title": ticket["title"],
        "category": knowledge["category"],
        "confirmed_finding": finding,
        "possible_root_cause": knowledge["cause"],
        "diagnostic_evidence": evidence,
        "recommended_actions": knowledge["steps"],
        "ai_assistance": ai,
        "verification_required": True
    }
