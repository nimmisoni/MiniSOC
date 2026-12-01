"""Main application window."""
from __future__ import annotations

import queue
import time
from tkinter import messagebox

from core.config import APP_FULL_NAME, APP_VERSION
from core.event_manager import ALERT_NEW, ALERTS_CHANGED, MONITOR_STATUS, TOOLS_UPDATED
from core.logger import get_logger
from gui.common import COLORS, font, setup_ttk_style
from gui.compat import HAVE_CTK, ctk, tk
from gui.login import LoginFrame
from gui.sidebar import Sidebar

log = get_logger("gui")


def _page_classes():
    from gui.alerts import AlertsIncidentsPage
    from gui.dashboard import DashboardPage
    from gui.ioc_analyzer import IOCPage
    from gui.log_monitor import LogMonitorPage
    from gui.network_monitor import NetworkMonitorPage
    from gui.nmap_scanner import NmapPage
    from gui.osint import OSINTPage
    from gui.reports import ReportsPage
    from gui.settings import SettingsPage
    from gui.vulnerability_scanner import VulnScannerPage
    from gui.wireshark import WiresharkPage
    return {"dashboard": DashboardPage, "network": NetworkMonitorPage, "nmap": NmapPage, "wireshark": WiresharkPage,
            "ioc": IOCPage, "vuln": VulnScannerPage, "osint": OSINTPage, "logs": LogMonitorPage,
            "alerts": AlertsIncidentsPage, "reports": ReportsPage, "settings": SettingsPage}


class MiniSOCApp(ctk.CTk):
    def __init__(self, controller, skip_login: bool = False):
        mode = controller.db.get_setting("appearance_mode", "dark")
        ctk.set_appearance_mode("light" if mode == "light" else "dark")
        ctk.set_default_color_theme("dark-blue")
        super().__init__()
        self.controller = controller
        self.title(f"{APP_FULL_NAME}  v{APP_VERSION}")
        self.geometry("1440x880")
        self.minsize(1180, 720)
        self.configure(fg_color=COLORS["bg"])
        setup_ttk_style(self)
        self._ui_queue: queue.Queue = queue.Queue()
        controller.set_ui_dispatcher(self._ui_queue.put)
        self.protocol("WM_DELETE_WINDOW", self.exit_app)
        self.pages: dict = {}
        self.current: str | None = None
        self._closing = False
        self.after(50, self._pump)
        if skip_login:
            users = controller.db.list_users()
            self._on_login(users[0] if users else {"id": None, "username": "analyst", "role": "admin"})
        else:
            self.login = LoginFrame(self, controller, self._on_login)
            self.login.pack(fill="both", expand=True)

    # ------------------------------------------------------- UI queue
    def _pump(self):
        """Run callbacks queued by worker threads on the Tk main thread."""
        n = 0
        try:
            while n < 300:
                fn = self._ui_queue.get_nowait()
                n += 1
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    log.exception("UI callback failed")
        except queue.Empty:
            pass
        if not self._closing:
            self.after(50, self._pump)

    # ---------------------------------------------------------- layout
    def _on_login(self, user: dict):
        self.controller.current_user = user
        if hasattr(self, "login"):
            self.login.destroy()
        self.sidebar = Sidebar(self, self.show_page, self.exit_app)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.set_user(user.get("username", "?"), user.get("role", ""))
        right = ctk.CTkFrame(self, fg_color=COLORS["bg"], corner_radius=0)
        right.pack(side="left", fill="both", expand=True)
        self.container = ctk.CTkFrame(right, fg_color=COLORS["bg"], corner_radius=0)
        self.container.pack(fill="both", expand=True)
        self._build_statusbar(right)
        self._classes = _page_classes()
        ev = self.controller.events
        ev.subscribe(ALERT_NEW, self._on_alert)
        ev.subscribe(ALERTS_CHANGED, lambda _p: self._update_badge())
        ev.subscribe(MONITOR_STATUS, lambda _p: self._update_status_indicators())
        ev.subscribe(TOOLS_UPDATED, lambda _p: self._update_status_indicators())
        self.show_page("dashboard")
        self.controller.run_task(self.controller.detect_tools)
        self._update_badge()
        self._clock()
        if not HAVE_CTK:
            self.set_status("CustomTkinter not installed - running with the Tkinter fallback theme "
                            "(pip install customtkinter)", "warn")

    def _build_statusbar(self, master):
        bar = ctk.CTkFrame(master, fg_color=COLORS["sidebar"], corner_radius=0, height=30)
        bar.pack(fill="x", side="bottom")
        self.status_lbl = ctk.CTkLabel(bar, text="Ready", font=font(11), text_color=COLORS["muted"], anchor="w")
        self.status_lbl.pack(side="left", padx=12)
        self.clock_lbl = ctk.CTkLabel(bar, text="", font=font(11), text_color=COLORS["muted"])
        self.clock_lbl.pack(side="right", padx=12)
        self.ind_tools = ctk.CTkLabel(bar, text="Tools: detecting...", font=font(11), text_color=COLORS["muted"])
        self.ind_tools.pack(side="right", padx=12)
        self.ind_logs = ctk.CTkLabel(bar, text="● Logs: off", font=font(11), text_color="#64748b")
        self.ind_logs.pack(side="right", padx=12)
        self.ind_net = ctk.CTkLabel(bar, text="● Network: off", font=font(11), text_color="#64748b")
        self.ind_net.pack(side="right", padx=12)

    def _clock(self):
        if self._closing:
            return
        self.clock_lbl.configure(text=time.strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._clock)

    def set_status(self, text: str, kind: str = "info"):
        color = {"info": COLORS["muted"], "ok": "#4ade80", "warn": "#facc15", "error": "#f87171"}.get(kind,
                                                                                                       COLORS["muted"])
        try:
            self.status_lbl.configure(text=text[:200], text_color=color)
        except (AttributeError, tk.TclError):
            pass

    def _update_status_indicators(self):
        c = self.controller
        if c.network.running:
            self.ind_net.configure(text=f"● Network: {c.network.engine}", text_color="#4ade80")
        else:
            self.ind_net.configure(text="● Network: off", text_color="#64748b")
        if c.log_monitor.running:
            self.ind_logs.configure(text=f"● Logs: {c.log_monitor.mode}", text_color="#4ade80")
        else:
            self.ind_logs.configure(text="● Logs: off", text_color="#64748b")
        st = c.tools.status()
        if st:
            ok = sum(1 for i in st.values() if i.available)
            self.ind_tools.configure(text=f"Tools: {ok}/{len(st)} available",
                                     text_color="#4ade80" if ok == len(st) else "#facc15")

    def _on_alert(self, alert: dict):
        self._update_badge()
        if alert.get("severity") in ("Critical", "High"):
            self.set_status(f"[{alert['severity'].upper()} ALERT] {alert['category']}: {alert['description']}",
                            "error")
            try:
                self.bell()
            except tk.TclError:
                pass

    def _update_badge(self):
        try:
            self.sidebar.set_alert_badge(self.controller.db.count_new_alerts())
        except Exception:  # noqa: BLE001
            pass

    # -------------------------------------------------------- navigation
    def show_page(self, key: str):
        if key == self.current:
            return
        if key not in self.pages:
            try:
                page = self._classes[key](self.container, self)
            except Exception as exc:  # noqa: BLE001
                log.exception("Failed to build page %s", key)
                messagebox.showerror("Error", f"Could not open page '{key}':\n{exc}")
                return
            self.pages[key] = page
        if self.current and self.current in self.pages:
            self.pages[self.current].on_hide()
            self.pages[self.current].pack_forget()
        self.current = key
        self.sidebar.set_active(key)
        page = self.pages[key]
        page.pack(fill="both", expand=True)
        page.on_show()

    # ------------------------------------------------------------- exit
    def exit_app(self):
        c = self.controller
        busy = []
        if c.network.running:
            busy.append("network monitoring")
        if c.tshark.running:
            busy.append("packet capture")
        if c.log_monitor.running:
            busy.append("log monitoring")
        msg = "Exit MiniSOC?"
        if busy:
            msg += f"\n\nRunning: {', '.join(busy)}. They will be stopped safely."
        if not messagebox.askyesno("Exit", msg, parent=self):
            return
        self._closing = True
        self.set_status("Shutting down ...", "warn")
        self.update_idletasks()
        for p in self.pages.values():
            try:
                p.on_hide()
            except Exception:  # noqa: BLE001
                pass
        try:
            c.shutdown()
        finally:
            self.destroy()
