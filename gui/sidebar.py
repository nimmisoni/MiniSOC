"""Left navigation sidebar."""
from __future__ import annotations

from typing import Callable

from core.config import APP_NAME, APP_VERSION
from gui.common import COLORS, font
from gui.compat import ctk

NAV_ITEMS = [
    ("dashboard", "▣  Dashboard"),
    ("network", "⇄  Network Monitoring"),
    ("nmap", "◎  Nmap Scanner"),
    ("wireshark", "≡  Wireshark Analyzer"),
    ("ioc", "⚑  IOC Analyzer"),
    ("vuln", "⚠  Vulnerability Scanner"),
    ("osint", "☉  OSINT Tools"),
    ("logs", "☰  Log Monitoring"),
    ("alerts", "⚡  Alerts & Incidents"),
    ("reports", "⎙  Reports"),
    ("settings", "⚙  Settings"),
]


class Sidebar(ctk.CTkFrame):
    def __init__(self, master, on_navigate: Callable[[str], None], on_exit: Callable[[], None]):
        super().__init__(master, fg_color=COLORS["sidebar"], corner_radius=0, width=230)
        self.pack_propagate(False)
        self.on_navigate = on_navigate
        self.buttons: dict[str, ctk.CTkButton] = {}
        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(18, 4))
        ctk.CTkLabel(brand, text="\u26e8 " + APP_NAME, font=font(22, "bold"), text_color=COLORS["accent"],
                     anchor="w").pack(fill="x")
        ctk.CTkLabel(brand, text="Security Operations Center", font=font(10), text_color=COLORS["muted"],
                     anchor="w").pack(fill="x")
        ctk.CTkFrame(self, fg_color=COLORS["border"], height=1).pack(fill="x", padx=12, pady=10)
        for key, text in NAV_ITEMS:
            b = ctk.CTkButton(self, text=text, anchor="w", height=36, corner_radius=6, font=font(13),
                              fg_color="transparent", hover_color=COLORS["panel2"], text_color=COLORS["text"],
                              command=lambda k=key: self.on_navigate(k))
            b.pack(fill="x", padx=10, pady=2)
            self.buttons[key] = b
        ctk.CTkFrame(self, fg_color="transparent").pack(fill="both", expand=True)
        self.badge = ctk.CTkLabel(self, text="", font=font(11, "bold"), text_color="#fca5a5", anchor="w")
        self.badge.pack(fill="x", padx=18)
        self.user_lbl = ctk.CTkLabel(self, text="", font=font(10), text_color=COLORS["muted"], anchor="w")
        self.user_lbl.pack(fill="x", padx=18, pady=(2, 6))
        ctk.CTkButton(self, text="⏻  Exit", anchor="w", height=36, corner_radius=6, font=font(13, "bold"),
                      fg_color="#3f1515", hover_color=COLORS["danger"], text_color="#fecaca",
                      command=on_exit).pack(fill="x", padx=10, pady=(4, 6))
        ctk.CTkLabel(self, text=f"v{APP_VERSION}", font=font(9), text_color=COLORS["muted"]).pack(pady=(0, 10))

    def set_active(self, key: str) -> None:
        for k, b in self.buttons.items():
            if k == key:
                b.configure(fg_color=COLORS["accent"], text_color="#001018")
            else:
                b.configure(fg_color="transparent", text_color=COLORS["text"])

    def set_alert_badge(self, new_alerts: int) -> None:
        self.badge.configure(text=f"● {new_alerts} new alert(s)" if new_alerts else "")

    def set_user(self, username: str, role: str) -> None:
        self.user_lbl.configure(text=f"Signed in as {username} ({role})")
