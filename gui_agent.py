import tkinter as tk
from tkinter import messagebox

import threading
import queue
import time
import platform
import socket
import os

from pathlib import Path
from urllib.parse import urlsplit

import psutil
import requests


# ==========================================
# CONFIGURATION
# ==========================================

DEFAULT_SERVER = "http://127.0.0.1:8001"

HEARTBEAT_INTERVAL = 15

BACKGROUND = "#0b1120"
PANEL = "#141e30"
BORDER = "#334155"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
BLUE = "#38bdf8"
GREEN = "#22c55e"
RED = "#ef4444"
YELLOW = "#f59e0b"


class ResolveOpsAgent:

    def __init__(self, root):

        self.root = root

        self.root.title(
            "ResolveOps AI - Windows Agent"
        )

        screen_width = root.winfo_screenwidth()
        screen_height = root.winfo_screenheight()

        width = min(900, int(screen_width * 0.90))
        height = min(780, int(screen_height * 0.85))

        x = (screen_width - width) // 2
        y = (screen_height - height) // 2

        self.root.geometry(
            f"{width}x{height}+{x}+{y}"
        )

        self.root.minsize(480, 350)

        self.root.configure(bg=BACKGROUND)

        self.device_id = None
        self.device_token = None
        self.server_url = None

        self.worker = None

        self.stop_event = threading.Event()

        self.events = queue.Queue()

        self.closing = False

        self.consent = tk.BooleanVar(value=False)

        self.status = tk.StringVar(
            value="Not connected"
        )

        self.cpu_value = tk.StringVar(value="--%")
        self.ram_value = tk.StringVar(value="--%")
        self.disk_value = tk.StringVar(value="--%")

        self.build_ui()

        self.root.after(
            100,
            self.process_events
        )

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close_application
        )


    # ==========================================
    # USER INTERFACE
    # ==========================================

    def build_ui(self):

        # Header

        header = tk.Frame(
            self.root,
            bg=PANEL,
            padx=18,
            pady=10
        )

        header.pack(fill="x")

        tk.Label(
            header,
            text="ResolveOps AI",
            font=("Segoe UI", 22, "bold"),
            bg=PANEL,
            fg=BLUE
        ).pack(anchor="w")

        tk.Label(
            header,
            text="Intelligent Windows Monitoring Agent",
            font=("Segoe UI", 10),
            bg=PANEL,
            fg=MUTED
        ).pack(anchor="w")


        # ======================================
        # FIXED MONITORING BUTTONS
        # ======================================

        controls = tk.Frame(
            self.root,
            bg=BACKGROUND,
            padx=15,
            pady=10
        )

        controls.pack(fill="x")

        self.start_button = tk.Button(
            controls,
            text="Start Monitoring",
            command=self.start_monitoring,
            bg=GREEN,
            fg=BACKGROUND,
            activebackground=GREEN,
            font=("Segoe UI", 11, "bold"),
            relief="flat",
            pady=8,
            cursor="hand2",
            state="disabled"
        )

        self.start_button.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 5)
        )

        self.stop_button = tk.Button(
            controls,
            text="Stop Monitoring",
            command=self.stop_monitoring,
            bg=RED,
            fg="white",
            activebackground=RED,
            font=("Segoe UI", 11, "bold"),
            relief="flat",
            pady=8,
            cursor="hand2",
            state="disabled"
        )

        self.stop_button.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(5, 0)
        )


        # ======================================
        # FIXED CONNECTION STATUS
        # ======================================

        status_frame = tk.Frame(
            self.root,
            bg=PANEL,
            padx=15,
            pady=8
        )

        status_frame.pack(
            fill="x",
            padx=15,
            pady=(0, 8)
        )

        tk.Label(
            status_frame,
            text="Connection Status",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 10)
        ).pack(side="left")

        self.status_label = tk.Label(
            status_frame,
            textvariable=self.status,
            bg=PANEL,
            fg=YELLOW,
            font=("Segoe UI", 11, "bold")
        )

        self.status_label.pack(side="right")


        # ======================================
        # SCROLLABLE CONTENT AREA
        # ======================================

        scroll_container = tk.Frame(
            self.root,
            bg=BACKGROUND
        )

        scroll_container.pack(
            fill="both",
            expand=True
        )

        self.canvas = tk.Canvas(
            scroll_container,
            bg=BACKGROUND,
            highlightthickness=0
        )

        scrollbar = tk.Scrollbar(
            scroll_container,
            orient="vertical",
            command=self.canvas.yview
        )

        scrollbar.pack(
            side="right",
            fill="y"
        )

        self.canvas.pack(
            side="left",
            fill="both",
            expand=True
        )

        self.canvas.configure(
            yscrollcommand=scrollbar.set
        )

        body = tk.Frame(
            self.canvas,
            bg=BACKGROUND,
            padx=15,
            pady=5
        )

        self.canvas_window = (
            self.canvas.create_window(
                (0, 0),
                window=body,
                anchor="nw"
            )
        )

        body.bind(
            "<Configure>",
            self.update_scroll_region
        )

        self.canvas.bind(
            "<Configure>",
            self.resize_canvas
        )

        self.canvas.bind_all(
            "<MouseWheel>",
            self.mouse_scroll
        )


        # ======================================
        # SECURE DEVICE CONNECTION
        # ======================================

        connection = tk.LabelFrame(
            body,
            text=" Secure Device Connection ",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 10, "bold"),
            padx=12,
            pady=8
        )

        connection.pack(
            fill="x",
            pady=(0, 10)
        )

        tk.Label(
            connection,
            text="Server URL",
            bg=PANEL,
            fg=MUTED
        ).pack(anchor="w")

        self.server_entry = tk.Entry(
            connection,
            bg=BACKGROUND,
            fg=TEXT,
            insertbackground=TEXT,
            disabledbackground=BACKGROUND,
            disabledforeground=MUTED,
            font=("Segoe UI", 10),
            relief="flat"
        )

        self.server_entry.pack(
            fill="x",
            ipady=5,
            pady=(3, 8)
        )

        self.server_entry.insert(
            0,
            DEFAULT_SERVER
        )

        tk.Label(
            connection,
            text="One-time Enrollment Code",
            bg=PANEL,
            fg=MUTED
        ).pack(anchor="w")

        self.code_entry = tk.Entry(
            connection,
            bg=BACKGROUND,
            fg=TEXT,
            insertbackground=TEXT,
            disabledbackground=BACKGROUND,
            disabledforeground=MUTED,
            font=("Segoe UI", 10),
            show="*",
            relief="flat"
        )

        self.code_entry.pack(
            fill="x",
            ipady=5,
            pady=(3, 8)
        )

        self.consent_checkbox = tk.Checkbutton(
            connection,
            text=(
                "I consent to CPU, RAM, disk, "
                "hostname, OS and uptime monitoring."
            ),
            variable=self.consent,
            command=self.consent_changed,
            bg=PANEL,
            fg=TEXT,
            selectcolor=BACKGROUND,
            activebackground=PANEL,
            activeforeground=TEXT,
            wraplength=400,
            justify="left"
        )

        self.consent_checkbox.pack(anchor="w")

        self.connect_button = tk.Button(
            connection,
            text="Connect My Laptop",
            command=self.connect_device,
            bg=BLUE,
            fg=BACKGROUND,
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            pady=6,
            cursor="hand2"
        )

        self.connect_button.pack(
            fill="x",
            pady=(8, 0)
        )


        # ======================================
        # LIVE SYSTEM METRICS
        # ======================================

        metrics = tk.Frame(
            body,
            bg=BACKGROUND
        )

        metrics.pack(
            fill="x",
            pady=(0, 10)
        )

        self.create_metric(
            metrics,
            "CPU Usage",
            self.cpu_value
        )

        self.create_metric(
            metrics,
            "Memory Usage",
            self.ram_value
        )

        self.create_metric(
            metrics,
            "Disk Usage",
            self.disk_value
        )


        # ======================================
        # DEVICE INFORMATION
        # ======================================

        info = tk.Frame(
            body,
            bg=PANEL,
            padx=12,
            pady=10
        )

        info.pack(
            fill="x",
            pady=(0, 10)
        )

        tk.Label(
            info,
            text="Device Information",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        tk.Label(
            info,
            text=socket.gethostname(),
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 11)
        ).pack(anchor="w")

        tk.Label(
            info,
            text=platform.platform(),
            bg=PANEL,
            fg=MUTED,
            wraplength=400,
            justify="left"
        ).pack(anchor="w")

        self.device_label = tk.Label(
            info,
            text="Device ID: Not registered",
            bg=PANEL,
            fg=MUTED,
            wraplength=400
        )

        self.device_label.pack(anchor="w")

        tk.Label(
            info,
            text="Heartbeat interval: 15 seconds",
            bg=PANEL,
            fg=MUTED
        ).pack(anchor="w")


        # ======================================
        # ACTIVITY LOG
        # ======================================

        log_frame = tk.LabelFrame(
            body,
            text=" Activity Log ",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 10, "bold"),
            padx=8,
            pady=8
        )

        log_frame.pack(
            fill="x",
            pady=(0, 10)
        )

        log_scroll = tk.Scrollbar(
            log_frame
        )

        log_scroll.pack(
            side="right",
            fill="y"
        )

        self.log_box = tk.Text(
            log_frame,
            height=7,
            bg=BACKGROUND,
            fg=GREEN,
            font=("Consolas", 10),
            relief="flat",
            wrap="word",
            state="disabled",
            yscrollcommand=log_scroll.set
        )

        self.log_box.pack(
            side="left",
            fill="both",
            expand=True
        )

        log_scroll.configure(
            command=self.log_box.yview
        )

        footer = tk.Label(
            body,
            text=(
                "ResolveOps AI | "
                "Secure Infrastructure Monitoring"
            ),
            bg=BACKGROUND,
            fg=MUTED,
            font=("Segoe UI", 9)
        )

        footer.pack(pady=5)

        self.log(
            "Agent ready. Enter enrollment code."
        )


    # ==========================================
    # RESPONSIVE SCROLLING
    # ==========================================

    def update_scroll_region(self, event=None):

        self.canvas.configure(
            scrollregion=self.canvas.bbox("all")
        )


    def resize_canvas(self, event):

        self.canvas.itemconfigure(
            self.canvas_window,
            width=event.width
        )


    def mouse_scroll(self, event):

        if event.widget == self.log_box:
            return

        self.canvas.yview_scroll(
            int(-event.delta / 120),
            "units"
        )


    # ==========================================
    # METRIC CARDS
    # ==========================================

    def create_metric(
        self,
        parent,
        title,
        variable
    ):

        frame = tk.Frame(
            parent,
            bg=PANEL,
            padx=6,
            pady=10
        )

        frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=3
        )

        tk.Label(
            frame,
            text=title,
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9)
        ).pack()

        tk.Label(
            frame,
            textvariable=variable,
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 20, "bold")
        ).pack(pady=4)


    # ==========================================
    # THREAD-SAFE EVENTS
    # ==========================================

    def emit(self, event, data=None):

        self.events.put((event, data))


    def log(self, message):

        timestamp = time.strftime("%H:%M:%S")

        self.log_box.configure(
            state="normal"
        )

        self.log_box.insert(
            "end",
            f"[{timestamp}] {message}\n"
        )

        # Prevent unlimited log growth.

        line_count = int(
            self.log_box.index("end-1c").split(".")[0]
        )

        if line_count > 500:

            self.log_box.delete(
                "1.0",
                "101.0"
            )

        self.log_box.see("end")

        self.log_box.configure(
            state="disabled"
        )


    def set_status(self, text, color):

        self.status.set(text)

        self.status_label.configure(
            fg=color
        )


    def process_events(self):

        while True:

            try:

                event, data = (
                    self.events.get_nowait()
                )

            except queue.Empty:

                break

            if event == "log":

                self.log(data)

            elif event == "status":

                self.set_status(*data)

            elif event == "metrics":

                self.cpu_value.set(
                    f"{data['cpu']:.1f}%"
                )

                self.ram_value.set(
                    f"{data['ram']:.1f}%"
                )

                self.disk_value.set(
                    f"{data['disk']:.1f}%"
                )

            elif event == "enrolled":

                self.device_id = data["device_id"]

                self.device_token = data["device_token"]

                self.code_entry.configure(
                    state="normal"
                )

                self.code_entry.delete(
                    0,
                    "end"
                )

                self.code_entry.configure(
                    state="disabled"
                )

                self.device_label.configure(
                    text=(
                        "Device ID: "
                        + self.device_id
                    )
                )

                self.set_status(
                    "Registered",
                    GREEN
                )

                self.start_button.configure(
                    state=(
                        "normal"
                        if self.consent.get()
                        else "disabled"
                    )
                )

                self.log(
                    "Device enrollment successful."
                )

                self.log(
                    "Click Start Monitoring at the top."
                )

            elif event == "enrollment_failed":

                self.connect_button.configure(
                    state="normal"
                )

                self.server_entry.configure(
                    state="normal"
                )

                self.code_entry.configure(
                    state="normal"
                )

                self.set_status(
                    "Connection failed",
                    RED
                )

                self.log(data)

                if not self.closing:

                    messagebox.showerror(
                        "Enrollment Failed",
                        data
                    )

            elif event == "monitor_stopped":

                self.stop_button.configure(
                    state="disabled"
                )

                self.start_button.configure(
                    state=(
                        "normal"
                        if (
                            self.device_token
                            and self.consent.get()
                        )
                        else "disabled"
                    )
                )

            elif event == "unauthorized":

                self.device_token = None
                self.device_id = None

                self.device_label.configure(
                    text="Device ID: Not registered"
                )

                self.start_button.configure(
                    state="disabled"
                )

                self.connect_button.configure(
                    state="normal"
                )

                self.server_entry.configure(
                    state="normal"
                )

                self.code_entry.configure(
                    state="normal"
                )

        if not self.closing:

            self.root.after(
                100,
                self.process_events
            )


    # ==========================================
    # CONSENT MANAGEMENT
    # ==========================================

    def consent_changed(self):

        if not self.consent.get():

            self.stop_event.set()

            self.start_button.configure(
                state="disabled"
            )

            self.stop_button.configure(
                state="disabled"
            )

            self.log(
                "Monitoring consent withdrawn."
            )

            self.set_status(
                "Consent withdrawn",
                YELLOW
            )

        elif self.device_token:

            if not (
                self.worker
                and self.worker.is_alive()
            ):

                self.start_button.configure(
                    state="normal"
                )

                self.set_status(
                    "Registered",
                    GREEN
                )


    # ==========================================
    # SERVER VALIDATION
    # ==========================================

    def validate_server(self, url):

        url = url.strip().rstrip("/")

        parsed = urlsplit(url)

        if not parsed.hostname:

            raise ValueError(
                "Enter a valid server URL."
            )

        if parsed.username or parsed.password:

            raise ValueError(
                "Credentials in URLs are not allowed."
            )

        if (
            parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):

            raise ValueError(
                "Enter the server base URL only."
            )

        # Validate port if supplied.

        _ = parsed.port

        if parsed.scheme == "https":

            return url

        if (
            parsed.scheme == "http"
            and parsed.hostname in (
                "127.0.0.1",
                "localhost"
            )
        ):

            return url

        raise ValueError(
            "Remote connections require HTTPS."
        )


    # ==========================================
    # AUTOMATIC DEVICE ENROLLMENT
    # ==========================================

    def connect_device(self):

        if not self.consent.get():

            messagebox.showwarning(
                "Consent Required",
                "Please approve device monitoring."
            )

            return

        try:

            server = self.validate_server(
                self.server_entry.get()
            )

        except ValueError as error:

            messagebox.showerror(
                "Invalid Server",
                str(error)
            )

            return

        code = self.code_entry.get().strip()

        if not 20 <= len(code) <= 200:

            messagebox.showwarning(
                "Enrollment Required",
                "Enter a valid enrollment code."
            )

            return

        self.server_url = server

        self.connect_button.configure(
            state="disabled"
        )

        self.server_entry.configure(
            state="disabled"
        )

        self.code_entry.configure(
            state="disabled"
        )

        self.set_status(
            "Connecting...",
            YELLOW
        )

        self.log(
            "Connecting to ResolveOps server..."
        )

        self.worker = threading.Thread(
            target=self.enroll_worker,
            args=(server, code),
            daemon=True
        )

        self.worker.start()


    def enroll_worker(self, server, code):

        try:

            response = requests.post(
                server + "/api/agent/enroll",

                json={
                    "enrollment_code": code,
                    "hostname": socket.gethostname()[:100]
                },

                timeout=15,

                allow_redirects=False
            )

            if response.status_code != 200:

                raise RuntimeError(
                    "Enrollment rejected "
                    f"(HTTP {response.status_code}). "
                    "Generate a new enrollment code."
                )

            data = response.json()

            if (
                not isinstance(data, dict)
                or not data.get("device_id")
                or not data.get("device_token")
            ):

                raise RuntimeError(
                    "Invalid server response."
                )

            self.emit(
                "enrolled",
                data
            )

        except requests.RequestException:

            self.emit(
                "enrollment_failed",
                "Cannot connect to the server."
            )

        except (ValueError, RuntimeError) as error:

            self.emit(
                "enrollment_failed",
                str(error)
            )


    # ==========================================
    # REAL SYSTEM METRICS
    # ==========================================

    def collect_metrics(self):

        disk_path = (
            Path.home().anchor
            or os.path.abspath(os.sep)
        )

        return {

            "hostname": socket.gethostname()[:100],

            "os": platform.platform()[:200],

            "cpu": round(
                psutil.cpu_percent(interval=1),
                2
            ),

            "ram": round(
                psutil.virtual_memory().percent,
                2
            ),

            "disk": round(
                psutil.disk_usage(
                    disk_path
                ).percent,
                2
            ),

            "uptime": round(
                max(
                    0,
                    time.time() - psutil.boot_time()
                ) / 3600,
                2
            )

        }


    # ==========================================
    # START MONITORING
    # ==========================================

    def start_monitoring(self):

        if not self.device_token:

            return

        if not self.consent.get():

            messagebox.showwarning(
                "Consent Required",
                "Please approve device monitoring."
            )

            return

        if (
            self.worker
            and self.worker.is_alive()
        ):

            return

        self.stop_event.clear()

        self.start_button.configure(
            state="disabled"
        )

        self.stop_button.configure(
            state="normal"
        )

        self.set_status(
            "Starting...",
            YELLOW
        )

        self.log(
            "Monitoring started."
        )

        self.worker = threading.Thread(

            target=self.monitor_worker,

            args=(
                self.server_url,
                self.device_id,
                self.device_token
            ),

            daemon=True
        )

        self.worker.start()


    # ==========================================
    # HEARTBEAT WORKER
    # ==========================================

    def monitor_worker(
        self,
        server,
        device_id,
        token
    ):

        retry_delay = HEARTBEAT_INTERVAL

        try:

            with requests.Session() as session:

                session.headers.update({

                    "Authorization":
                        f"Bearer {token}"

                })

                while not self.stop_event.is_set():

                    try:

                        metrics = self.collect_metrics()

                        if self.stop_event.is_set():

                            break

                        self.emit(
                            "metrics",
                            metrics
                        )

                        payload = {

                            "device_id": device_id,

                            **metrics

                        }

                        response = session.post(

                            server
                            + "/api/agent/heartbeat",

                            json=payload,

                            timeout=10,

                            allow_redirects=False
                        )

                        if response.status_code in (
                            401,
                            403
                        ):

                            self.emit(
                                "status",
                                ("Access revoked", RED)
                            )

                            self.emit(
                                "log",
                                "Device authorization rejected."
                            )

                            self.emit(
                                "unauthorized"
                            )

                            return

                        if response.status_code != 200:

                            raise RuntimeError(
                                "Heartbeat rejected: "
                                f"HTTP {response.status_code}"
                            )

                        if self.stop_event.is_set():

                            break

                        self.emit(
                            "status",
                            ("Connected", GREEN)
                        )

                        self.emit(

                            "log",

                            "Heartbeat accepted | "

                            f"CPU: {metrics['cpu']}% | "

                            f"RAM: {metrics['ram']}% | "

                            f"Disk: {metrics['disk']}%"

                        )

                        retry_delay = HEARTBEAT_INTERVAL

                    except requests.RequestException:

                        self.emit(
                            "status",
                            ("Reconnecting...", YELLOW)
                        )

                        self.emit(
                            "log",
                            "Server unavailable. Retrying."
                        )

                        retry_delay = min(
                            retry_delay * 2,
                            120
                        )

                    except (
                        RuntimeError,
                        OSError,
                        psutil.Error
                    ) as error:

                        self.emit(
                            "status",
                            ("Monitoring error", RED)
                        )

                        self.emit(
                            "log",
                            str(error)
                        )

                        retry_delay = min(
                            retry_delay * 2,
                            120
                        )

                    if self.stop_event.wait(
                        retry_delay
                    ):

                        break

            self.emit(
                "status",
                ("Monitoring stopped", YELLOW)
            )

            self.emit(
                "log",
                "Monitoring stopped."
            )

        finally:

            self.emit(
                "monitor_stopped"
            )


    # ==========================================
    # STOP MONITORING
    # ==========================================

    def stop_monitoring(self):

        self.stop_event.set()

        self.stop_button.configure(
            state="disabled"
        )

        self.set_status(
            "Stopping...",
            YELLOW
        )


    # ==========================================
    # CLOSE APPLICATION
    # ==========================================

    def close_application(self):

        self.stop_event.set()

        self.closing = True

        self.device_token = None

        self.root.destroy()


# ==========================================
# APPLICATION ENTRY POINT
# ==========================================

if __name__ == "__main__":

    root = tk.Tk()

    application = ResolveOpsAgent(root)

    root.mainloop()