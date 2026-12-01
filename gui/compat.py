"""
GUI toolkit compatibility layer.

MiniSOC is written against the CustomTkinter API. When CustomTkinter is not
installed, this module provides a minimal drop-in replacement built on plain
Tkinter/ttk so that the application still starts (with a simpler look).

Usage everywhere in the GUI:   from gui.compat import ctk, tk, ttk, HAVE_CTK
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

try:
    import customtkinter as ctk  # type: ignore
    HAVE_CTK = True
except ImportError:  # ---------------------------------------------- fallback
    HAVE_CTK = False

    _BG = "#0f172a"
    _FG = "#e2e8f0"

    def _color(v, default=None):
        if v in (None, "transparent"):
            return default
        if isinstance(v, (tuple, list)):
            return v[-1]
        return v

    def _font(f):
        if isinstance(f, _Font):
            return f.as_tuple()
        return f

    def _common(kw: dict, bg_default=None) -> dict:
        """Translate CustomTkinter keyword arguments into Tk ones."""
        out = {}
        for k, v in list(kw.items()):
            if k == "fg_color":
                c = _color(v, bg_default)
                if c:
                    out["bg"] = c
            elif k == "text_color":
                out["fg"] = _color(v)
            elif k == "font":
                out["font"] = _font(v)
            elif k in ("corner_radius", "border_color", "hover_color", "border_width", "button_color",
                       "button_hover_color", "dropdown_fg_color", "segmented_button_selected_color",
                       "progress_color", "label_text", "dynamic_resizing", "placeholder_text_color",
                       "activate_scrollbars", "scrollbar_button_color", "checkbox_width", "checkbox_height",
                       "anchor_text"):
                continue
            else:
                out[k] = v
        return out

    class _Font:
        def __init__(self, family="Segoe UI", size=12, weight="normal", **_):
            self.family, self.size, self.weight = family, size, weight

        def as_tuple(self):
            return (self.family, self.size, "bold" if self.weight == "bold" else "normal")

    class _Mixin:
        _bg_default = _BG

        def configure(self, **kw):  # type: ignore[override]
            return super().configure(**_common(kw))  # type: ignore[misc]

        config = configure

        def cget(self, key):  # type: ignore[override]
            key = {"fg_color": "bg", "text_color": "fg"}.get(key, key)
            return super().cget(key)  # type: ignore[misc]

    class CTk(_Mixin, tk.Tk):
        def __init__(self, **kw):
            super().__init__()
            self.configure(bg=_BG)

    class CTkToplevel(_Mixin, tk.Toplevel):
        def __init__(self, master=None, **kw):
            super().__init__(master)
            self.configure(bg=_BG)

    def _parent_bg(master):
        try:
            return master.cget("bg") if master is not None else _BG
        except (tk.TclError, AttributeError):
            return _BG

    class CTkFrame(_Mixin, tk.Frame):
        def __init__(self, master=None, **kw):
            kw.setdefault("fg_color", "#1e293b")
            super().__init__(master, **_common(kw, _parent_bg(master)))

    class CTkLabel(_Mixin, tk.Label):
        def __init__(self, master=None, **kw):
            kw.setdefault("text_color", _FG)
            if kw.get("image") is None:
                kw.pop("image", None)
            kw.pop("width", None)
            kw.pop("height", None)
            parent_bg = _parent_bg(master)
            kw.setdefault("fg_color", parent_bg)
            super().__init__(master, **_common(kw, parent_bg))

    class CTkButton(_Mixin, tk.Button):
        def __init__(self, master=None, **kw):
            kw.setdefault("fg_color", "#0e7490")
            kw.setdefault("text_color", "white")
            if "width" in kw:
                kw["width"] = max(1, int(kw["width"]) // 9)
            kw.pop("height", None)
            super().__init__(master, relief="flat", activebackground="#155e75", **_common(kw))

        def configure(self, **kw):  # type: ignore[override]
            kw.pop("height", None)
            if "width" in kw:
                kw["width"] = max(1, int(kw["width"]) // 9)
            return super().configure(**kw)

    class CTkEntry(_Mixin, tk.Entry):
        def __init__(self, master=None, **kw):
            self._placeholder = kw.pop("placeholder_text", "")
            if "width" in kw:
                kw["width"] = max(5, int(kw["width"]) // 8)
            kw.pop("height", None)
            kw.setdefault("fg_color", "#0b1220")
            kw.setdefault("text_color", _FG)
            super().__init__(master, insertbackground=_FG, relief="flat", **_common(kw))

    class CTkTextbox(_Mixin, tk.Text):
        def __init__(self, master=None, **kw):
            kw.setdefault("fg_color", "#0b1220")
            kw.setdefault("text_color", _FG)
            if "width" in kw:
                kw["width"] = max(10, int(kw["width"]) // 8)
            if "height" in kw:
                kw["height"] = max(2, int(kw["height"]) // 18)
            super().__init__(master, insertbackground=_FG, relief="flat", **_common(kw))

    class CTkOptionMenu(tk.OptionMenu):
        def __init__(self, master=None, values=None, variable=None, command=None, width=None, **kw):
            self._var = variable or tk.StringVar(value=(values or [""])[0])
            self._command = command
            values = values or [""]
            super().__init__(master, self._var, *values, command=self._on_select)
            tk.OptionMenu.configure(self, bg="#0e7490", fg="white", relief="flat", highlightthickness=0)

        def _on_select(self, value):
            if self._command:
                self._command(value)

        def set(self, value):
            self._var.set(value)

        def get(self):
            return self._var.get()

        def configure(self, **kw):  # type: ignore[override]
            if "values" in kw:
                menu = self["menu"]
                menu.delete(0, "end")
                for v in kw.pop("values"):
                    menu.add_command(label=v, command=lambda v=v: (self._var.set(v), self._on_select(v)))
            if "state" in kw:
                tk.OptionMenu.configure(self, state=kw.pop("state"))
            if kw.get("command"):
                self._command = kw.pop("command")

    CTkComboBox = CTkOptionMenu

    class CTkCheckBox(tk.Checkbutton):
        def __init__(self, master=None, text="", variable=None, command=None, onvalue=1, offvalue=0, **kw):
            self._var = variable or tk.IntVar(value=0)
            super().__init__(master, text=text, variable=self._var, command=command, onvalue=onvalue,
                             offvalue=offvalue, bg=_parent_bg(master), fg=_FG,
                             selectcolor="#0b1220", activebackground=_BG, activeforeground=_FG)

        def get(self):
            return self._var.get()

        def select(self):
            self._var.set(1)

        def deselect(self):
            self._var.set(0)

    CTkSwitch = CTkCheckBox

    class CTkProgressBar(ttk.Progressbar):
        def __init__(self, master=None, mode="determinate", width=200, height=None, **kw):
            super().__init__(master, mode=mode, length=width, maximum=1.0)

        def set(self, v):
            self["value"] = v

    class CTkScrollableFrame(tk.Frame):
        """Frame with vertical scrollbar; children are packed into .inner via the frame itself."""

        def __init__(self, master=None, **kw):
            outer = tk.Frame(master, bg=_color(kw.get("fg_color"), "#1e293b"))
            canvas = tk.Canvas(outer, bg=outer.cget("bg"), highlightthickness=0)
            sb = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
            super().__init__(canvas, bg=outer.cget("bg"))
            win = canvas.create_window((0, 0), window=self, anchor="nw")
            self.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
            canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))
            canvas.configure(yscrollcommand=sb.set)
            canvas.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            self._outer = outer
            for m in ("pack", "grid", "place", "pack_forget", "grid_forget"):
                setattr(self, m, getattr(outer, m))

    class CTkTabview(ttk.Notebook):
        def __init__(self, master=None, **kw):
            super().__init__(master)
            self._tabs: dict[str, tk.Frame] = {}

        def add(self, name):  # type: ignore[override]
            f = tk.Frame(self, bg="#1e293b")
            super().add(f, text=name)
            self._tabs[name] = f
            return f

        def tab(self, name):  # type: ignore[override]
            return self._tabs[name]

        def set(self, name):
            self.select(self._tabs[name])

        def get(self):
            idx = self.index(self.select())
            return list(self._tabs)[idx]

    class _CTkModule:
        """Namespace object mimicking the customtkinter module."""
        CTk = CTk
        CTkToplevel = CTkToplevel
        CTkFrame = CTkFrame
        CTkLabel = CTkLabel
        CTkButton = CTkButton
        CTkEntry = CTkEntry
        CTkTextbox = CTkTextbox
        CTkOptionMenu = CTkOptionMenu
        CTkComboBox = CTkComboBox
        CTkCheckBox = CTkCheckBox
        CTkSwitch = CTkSwitch
        CTkProgressBar = CTkProgressBar
        CTkScrollableFrame = CTkScrollableFrame
        CTkTabview = CTkTabview
        CTkFont = _Font
        StringVar = tk.StringVar
        IntVar = tk.IntVar
        BooleanVar = tk.BooleanVar

        @staticmethod
        def set_appearance_mode(_mode):
            return None

        @staticmethod
        def set_default_color_theme(_theme):
            return None

    ctk = _CTkModule()  # type: ignore[assignment]

__all__ = ["ctk", "tk", "ttk", "HAVE_CTK"]
