"""Login / first-run administrator setup screen."""
from __future__ import annotations

from typing import Callable

from core.config import APP_FULL_NAME
from core.database import DatabaseError
from gui.common import COLORS, button, entry, font, label
from gui.compat import ctk


class LoginFrame(ctk.CTkFrame):
    def __init__(self, master, controller, on_success: Callable[[dict], None]):
        super().__init__(master, fg_color=COLORS["bg"], corner_radius=0)
        self.c = controller
        self.on_success = on_success
        self.first_run = controller.db.user_count() == 0
        card = ctk.CTkFrame(self, fg_color=COLORS["panel"], corner_radius=14, border_width=1,
                            border_color=COLORS["border"])
        card.place(relx=0.5, rely=0.5, anchor="center")
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(padx=40, pady=30)
        ctk.CTkLabel(inner, text="\u26e8", font=font(48), text_color=COLORS["accent"]).pack()
        label(inner, APP_FULL_NAME, 18, "bold").pack(pady=(4, 2))
        label(inner, "Create the administrator account" if self.first_run else "Analyst sign-in", 12,
              color=COLORS["muted"]).pack(pady=(0, 16))
        self.user = entry(inner, "Username", width=300)
        self.user.pack(pady=5)
        self.pw = entry(inner, "Password (min 8 chars)", width=300, show="*")
        self.pw.pack(pady=5)
        self.pw2 = None
        if self.first_run:
            self.pw2 = entry(inner, "Confirm password", width=300, show="*")
            self.pw2.pack(pady=5)
        self.msg = label(inner, "", 11, color="#f87171")
        self.msg.pack(pady=(6, 4))
        button(inner, "Create account & sign in" if self.first_run else "Sign in", self.submit, width=300).pack(
            pady=(4, 0))
        self.user.focus_set()
        for w in (self.user, self.pw, self.pw2):
            if w is not None:
                w.bind("<Return>", lambda _e: self.submit())

    def submit(self):
        username, pw = self.user.get().strip(), self.pw.get()
        if not username or not pw:
            self.msg.configure(text="Username and password are required.")
            return
        if self.first_run:
            if self.pw2 is not None and pw != self.pw2.get():
                self.msg.configure(text="Passwords do not match.")
                return
            try:
                self.c.db.create_user(username, pw, "admin")
                self.c.db.set_setting("analyst_name", username)
            except DatabaseError as exc:
                self.msg.configure(text=str(exc))
                return
        user = self.c.db.verify_user(username, pw)
        if not user:
            self.msg.configure(text="Invalid username or password.")
            self.pw.delete(0, "end")
            return
        self.on_success(user)
