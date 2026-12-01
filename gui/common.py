"""Shared GUI widgets, theme and helpers."""
from __future__ import annotations

import os
import platform
import queue
import subprocess
from tkinter import filedialog, messagebox
from typing import Callable

from gui.compat import ctk, tk, ttk

# ------------------------------------------------------------------ theme
COLORS = {
    "bg": "#0b1120", "panel": "#111a2e", "panel2": "#16213a", "border": "#1f2d4a", "text": "#e2e8f0",
    "muted": "#94a3b8", "accent": "#06b6d4", "accent_hover": "#0891b2", "danger": "#dc2626",
    "danger_hover": "#b91c1c", "success": "#16a34a", "success_hover": "#15803d", "warning": "#d97706",
    "input": "#0a1222", "sidebar": "#070d1a",
}
SEVERITY_COLORS = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#3b82f6",
                   "Info": "#94a3b8", "Unknown": "#a78bfa"}
STATUS_COLORS = {"Open": "#ef4444", "Investigating": "#eab308", "Resolved": "#22c55e", "New": "#06b6d4",
                 "Acknowledged": "#eab308", "Closed": "#64748b", "Completed": "#22c55e", "Running": "#06b6d4",
                 "Error": "#ef4444", "Cancelled": "#94a3b8", "Timeout": "#f97316"}
FONT_FAMILY = "Segoe UI" if platform.system() == "Windows" else "DejaVu Sans"
MONO = "Consolas" if platform.system() == "Windows" else "DejaVu Sans Mono"


def font(size: int = 12, weight: str = "normal"):
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def mono(size: int = 11):
    return ctk.CTkFont(family=MONO, size=size)


def setup_ttk_style(root) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("SOC.Treeview", background=COLORS["panel"], fieldbackground=COLORS["panel"],
                    foreground=COLORS["text"], rowheight=26, borderwidth=0, font=(FONT_FAMILY, 10))
    style.configure("SOC.Treeview.Heading", background=COLORS["panel2"], foreground=COLORS["accent"],
                    relief="flat", font=(FONT_FAMILY, 10, "bold"))
    style.map("SOC.Treeview", background=[("selected", "#164e63")], foreground=[("selected", "#ffffff")])
    style.map("SOC.Treeview.Heading", background=[("active", COLORS["border"])])
    style.configure("Vertical.TScrollbar", background=COLORS["panel2"], troughcolor=COLORS["panel"],
                    bordercolor=COLORS["panel"], arrowcolor=COLORS["muted"])
    style.configure("Horizontal.TScrollbar", background=COLORS["panel2"], troughcolor=COLORS["panel"],
                    bordercolor=COLORS["panel"], arrowcolor=COLORS["muted"])
    style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=COLORS["panel2"], foreground=COLORS["text"], padding=(12, 5))
    style.map("TNotebook.Tab", background=[("selected", COLORS["accent"])])
    style.configure("TProgressbar", background=COLORS["accent"], troughcolor=COLORS["panel2"])


def fmt_bytes(n: float) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"


def open_path(path: str) -> None:
    """Open a file/folder with the OS default application (no shell)."""
    if not os.path.exists(path):
        messagebox.showerror("Open", f"Path does not exist:\n{path}")
        return
    try:
        if platform.system() == "Windows":
            os.startfile(path)  # type: ignore[attr-defined]  # noqa: S606
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", path])  # noqa: S603,S607
        else:
            subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa
    except OSError as exc:
        messagebox.showerror("Open", f"Could not open {path}:\n{exc}")


# ----------------------------------------------------------------- buttons
def button(master, text: str, command: Callable, kind: str = "primary", width: int = 120, **kw):
    colors = {"primary": (COLORS["accent"], COLORS["accent_hover"]),
              "danger": (COLORS["danger"], COLORS["danger_hover"]),
              "success": (COLORS["success"], COLORS["success_hover"]),
              "secondary": (COLORS["panel2"], COLORS["border"])}[kind]
    return ctk.CTkButton(master, text=text, command=command, width=width, height=32, fg_color=colors[0],
                         hover_color=colors[1], font=font(12, "bold"), corner_radius=6, **kw)


def label(master, text: str = "", size: int = 12, weight: str = "normal", color: str | None = None, **kw):
    return ctk.CTkLabel(master, text=text, font=font(size, weight), text_color=color or COLORS["text"], **kw)


def entry(master, placeholder: str = "", width: int = 220, **kw):
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=32, fg_color=COLORS["input"],
                        border_color=COLORS["border"], text_color=COLORS["text"], font=font(12), **kw)


def option(master, values: list[str], width: int = 180, command=None, variable=None):
    return ctk.CTkOptionMenu(master, values=values, width=width, height=32, command=command, variable=variable,
                             fg_color=COLORS["panel2"], button_color=COLORS["accent"],
                             button_hover_color=COLORS["accent_hover"], font=font(12), dynamic_resizing=False)


def checkbox(master, text: str, value: bool = False, command=None):
    var = tk.IntVar(value=1 if value else 0)
    cb = ctk.CTkCheckBox(master, text=text, variable=var, command=command, font=font(12),
                         text_color=COLORS["text"], fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"],
                         border_color=COLORS["muted"])
    cb.var = var  # type: ignore[attr-defined]
    return cb


def panel(master, **kw):
    kw.setdefault("fg_color", COLORS["panel"])
    kw.setdefault("corner_radius", 10)
    kw.setdefault("border_width", 1)
    kw.setdefault("border_color", COLORS["border"])
    return ctk.CTkFrame(master, **kw)


def tabview(master):
    return ctk.CTkTabview(master, fg_color=COLORS["panel"], segmented_button_selected_color=COLORS["accent"],
                          segmented_button_selected_hover_color=COLORS["accent_hover"],
                          segmented_button_fg_color=COLORS["panel2"], segmented_button_unselected_color=COLORS[
                              "panel2"], border_width=1, border_color=COLORS["border"])


# -------------------------------------------------------------- StatCard
class StatCard(ctk.CTkFrame):
    def __init__(self, master, title: str, value: str = "0", color: str = COLORS["accent"], subtitle: str = ""):
        super().__init__(master, fg_color=COLORS["panel"], corner_radius=10, border_width=1,
                         border_color=COLORS["border"])
        bar = ctk.CTkFrame(self, fg_color=color, width=5, corner_radius=3)
        bar.pack(side="left", fill="y", padx=(6, 0), pady=8)
        inner = ctk.CTkFrame(self, fg_color="transparent")
        inner.pack(side="left", fill="both", expand=True, padx=10, pady=6)
        ctk.CTkLabel(inner, text=title.upper(), font=font(10, "bold"), text_color=COLORS["muted"],
                     anchor="w").pack(fill="x")
        self.value = ctk.CTkLabel(inner, text=value, font=font(24, "bold"), text_color=color, anchor="w")
        self.value.pack(fill="x")
        self.sub = ctk.CTkLabel(inner, text=subtitle, font=font(10), text_color=COLORS["muted"], anchor="w")
        self.sub.pack(fill="x")

    def set(self, value, subtitle: str | None = None):
        self.value.configure(text=str(value))
        if subtitle is not None:
            self.sub.configure(text=subtitle)


class StatusDot(ctk.CTkFrame):
    """Small coloured dot + text (e.g. monitoring status)."""

    def __init__(self, master, text: str = "Stopped", color: str = "#64748b"):
        super().__init__(master, fg_color="transparent")
        self.dot = ctk.CTkLabel(self, text="●", font=font(16), text_color=color)
        self.dot.pack(side="left")
        self.lbl = ctk.CTkLabel(self, text=text, font=font(12, "bold"), text_color=COLORS["text"])
        self.lbl.pack(side="left", padx=(4, 0))

    def set(self, text: str, color: str):
        self.dot.configure(text_color=color)
        self.lbl.configure(text=text)


# ------------------------------------------------------------- DataTable
class DataTable(ctk.CTkFrame):
    """ttk.Treeview with scrollbars, sorting, severity colouring and search."""

    def __init__(self, master, columns: list[tuple[str, str, int]], height: int = 10,
                 on_select: Callable[[list[dict]], None] | None = None,
                 on_double: Callable[[dict], None] | None = None, severity_key: str | None = "severity",
                 status_key: str | None = None, selectmode: str = "extended"):
        super().__init__(master, fg_color=COLORS["panel"], corner_radius=8)
        self.columns = columns
        self.severity_key = severity_key
        self.status_key = status_key
        self.on_select = on_select
        self.on_double = on_double
        self._rows: dict[str, dict] = {}
        self._all: list[dict] = []
        self._filter = ""
        self._sort: tuple[str, bool] | None = None
        self._counter = 0
        self.tree = ttk.Treeview(self, columns=[c[0] for c in columns], show="headings", height=height,
                                 style="SOC.Treeview", selectmode=selectmode)
        for key, heading, width in columns:
            self.tree.heading(key, text=heading, command=lambda k=key: self._sort_by(k))
            self.tree.column(key, width=width, minwidth=40, stretch=True, anchor="w")
        vsb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        for sev, color in {**SEVERITY_COLORS, **{f"st_{k}": v for k, v in STATUS_COLORS.items()}}.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.tag_configure("odd", background="#0f1729")
        self.tree.tag_configure("flag", background="#3b1d1d")
        self.tree.bind("<<TreeviewSelect>>", self._selected)
        self.tree.bind("<Double-1>", self._double)

    # ---------------------------------------------------------- data
    def _values(self, row: dict) -> list:
        out = []
        for key, _, _ in self.columns:
            v = row.get(key, "")
            out.append("" if v is None else v)
        return out

    def _tags(self, row: dict, idx: int) -> tuple:
        tags = []
        if row.get("_flag"):
            tags.append("flag")
        elif idx % 2:
            tags.append("odd")
        if self.severity_key and row.get(self.severity_key) in SEVERITY_COLORS:
            tags.append(row[self.severity_key])
        elif self.status_key and row.get(self.status_key) in STATUS_COLORS:
            tags.append(f"st_{row[self.status_key]}")
        return tuple(tags)

    def _matches(self, row: dict) -> bool:
        if not self._filter:
            return True
        f = self._filter.lower()
        return any(f in str(v).lower() for v in row.values() if v is not None)

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        rows = [r for r in self._all if self._matches(r)]
        if self._sort:
            key, rev = self._sort
            rows.sort(key=lambda r: _sort_key(r.get(key)), reverse=rev)
        for i, r in enumerate(rows):
            iid = self._insert(r, i)
            self._rows[iid] = r

    def _insert(self, row: dict, idx: int, index="end") -> str:
        self._counter += 1
        iid = f"r{self._counter}"
        self.tree.insert("", index, iid=iid, values=self._values(row), tags=self._tags(row, idx))
        return iid

    def set_rows(self, rows: list[dict], keep_selection: bool = True) -> None:
        sel_ids = {r.get("id") for r in self.selected()} if keep_selection else set()
        y = self.tree.yview()[0] if self.tree.get_children() else 0
        self._all = list(rows)
        self._render()
        if sel_ids - {None}:
            for iid, r in self._rows.items():
                if r.get("id") in sel_ids:
                    self.tree.selection_add(iid)
        if y:
            self.tree.yview_moveto(y)

    def append_rows(self, rows: list[dict], max_rows: int = 1000, autoscroll: bool = True) -> None:
        for r in rows:
            self._all.append(r)
            if self._matches(r):
                iid = self._insert(r, len(self._rows))
                self._rows[iid] = r
        overflow = len(self._all) - max_rows
        if overflow > 0:
            self._all = self._all[overflow:]
            children = self.tree.get_children()
            for iid in children[:max(0, len(children) - max_rows)]:
                self.tree.delete(iid)
                self._rows.pop(iid, None)
        if autoscroll and rows:
            kids = self.tree.get_children()
            if kids:
                self.tree.see(kids[-1])

    def clear(self) -> None:
        self._all = []
        self._render()

    def rows(self) -> list[dict]:
        return list(self._all)

    def set_filter(self, text: str) -> None:
        self._filter = text.strip()
        self._render()

    def selected(self) -> list[dict]:
        return [self._rows[i] for i in self.tree.selection() if i in self._rows]

    def _sort_by(self, key: str) -> None:
        rev = bool(self._sort and self._sort[0] == key and not self._sort[1])
        self._sort = (key, rev)
        self._render()

    def _selected(self, _e=None) -> None:
        if self.on_select:
            self.on_select(self.selected())

    def _double(self, _e=None) -> None:
        sel = self.selected()
        if sel and self.on_double:
            self.on_double(sel[0])


def _sort_key(v):
    from core.config import SEVERITY_RANK
    if isinstance(v, (int, float)):
        return (0, v, "")
    if isinstance(v, str) and v in SEVERITY_RANK:
        return (0, SEVERITY_RANK[v], v)
    try:
        return (0, float(v), "")
    except (TypeError, ValueError):
        return (1, 0, str(v or "").lower())


# --------------------------------------------------------------- Console
class Console(ctk.CTkTextbox):
    """Read-only output console. write() is thread-safe (queued, flushed on the Tk thread)."""

    def __init__(self, master, height: int = 200, **kw):
        super().__init__(master, height=height, font=mono(11), fg_color="#050a14", text_color="#a7f3d0",
                         wrap="word", corner_radius=8, border_width=1, border_color=COLORS["border"], **kw)
        self._q: queue.Queue = queue.Queue()
        self.configure(state="disabled")
        for tag, color in (("err", "#fca5a5"), ("warn", "#fde68a"), ("info", "#67e8f9"), ("ok", "#86efac")):
            try:
                self.tag_config(tag, foreground=color)
            except Exception:  # noqa: BLE001
                pass
        self._alive = True
        self.after(150, self._flush)

    def write(self, line: str) -> None:
        self._q.put(str(line))

    def _flush(self) -> None:
        if not self._alive:
            return
        lines = []
        try:
            while len(lines) < 500:
                lines.append(self._q.get_nowait())
        except queue.Empty:
            pass
        if lines:
            self.configure(state="normal")
            for ln in lines:
                low = ln.lower()
                tag = ("err" if ("[!]" in ln or "error" in low or "failed" in low) else
                       "warn" if "warning" in low else "info" if ln.startswith(("[*]", "=====")) else
                       "ok" if ln.startswith("[+]") else None)
                if tag:
                    self.insert("end", ln + "\n", tag)
                else:
                    self.insert("end", ln + "\n")
            try:
                if float(self.index("end").split(".")[0]) > 5000:
                    self.delete("1.0", "1000.0")
            except Exception:  # noqa: BLE001
                pass
            self.see("end")
            self.configure(state="disabled")
        try:
            self.after(150, self._flush)
        except tk.TclError:
            self._alive = False

    def clear(self) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")

    def set_text(self, text: str) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.insert("end", text)
        self.configure(state="disabled")

    def destroy(self):
        self._alive = False
        super().destroy()


class TextView(ctk.CTkTextbox):
    """Read-only text panel for details / reports."""

    def __init__(self, master, height: int = 200, mono_font: bool = False, **kw):
        super().__init__(master, height=height, font=mono(11) if mono_font else font(12), wrap="word",
                         fg_color=COLORS["input"], text_color=COLORS["text"], corner_radius=8, border_width=1,
                         border_color=COLORS["border"], **kw)
        self.configure(state="disabled")
        for tag, color in (("h", COLORS["accent"]), ("bad", "#f87171"), ("good", "#4ade80"), ("warn", "#facc15"),
                           ("muted", COLORS["muted"])):
            try:
                self.tag_config(tag, foreground=color)
            except Exception:  # noqa: BLE001
                pass

    def set_text(self, text: str) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.insert("end", text)
        self.configure(state="disabled")

    def set_segments(self, segments: list[tuple[str, str | None]]) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        for text, tag in segments:
            if tag:
                self.insert("end", text, tag)
            else:
                self.insert("end", text)
        self.configure(state="disabled")


# ------------------------------------------------------------- Charts
class ChartPanel(ctk.CTkFrame):
    """Matplotlib figure embedded in a dark panel."""

    def __init__(self, master, title: str = "", figsize=(4.2, 2.6)):
        super().__init__(master, fg_color=COLORS["panel"], corner_radius=10, border_width=1,
                         border_color=COLORS["border"])
        from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
        from matplotlib.figure import Figure
        if title:
            ctk.CTkLabel(self, text=title, font=font(12, "bold"), text_color=COLORS["text"], anchor="w").pack(
                fill="x", padx=10, pady=(8, 0))
        self.fig = Figure(figsize=figsize, dpi=90, facecolor=COLORS["panel"])
        self.ax = self.fig.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.fig, master=self)
        self.canvas.get_tk_widget().configure(bg=COLORS["panel"], highlightthickness=0)
        self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=6, pady=6)
        self._style()

    def _style(self):
        ax = self.ax
        ax.set_facecolor(COLORS["panel"])
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color(COLORS["border"])
        ax.tick_params(colors=COLORS["muted"], labelsize=8)

    def _empty(self, msg="No data yet"):
        self.ax.text(0.5, 0.5, msg, ha="center", va="center", color=COLORS["muted"], fontsize=10,
                     transform=self.ax.transAxes)
        self.ax.set_xticks([])
        self.ax.set_yticks([])

    def bar(self, data: dict, colors: dict | list | None = None, horizontal: bool = False):
        self.ax.clear()
        self._style()
        if not data or not any(data.values()):
            self._empty()
        else:
            labels = [str(k) for k in data]
            vals = list(data.values())
            if isinstance(colors, dict):
                cols = [colors.get(k, COLORS["accent"]) for k in data]
            else:
                cols = colors or COLORS["accent"]
            if horizontal:
                bars = self.ax.barh(labels, vals, color=cols)
                self.ax.invert_yaxis()
            else:
                bars = self.ax.bar(labels, vals, color=cols)
                if len(labels) > 5:
                    for lbl in self.ax.get_xticklabels():
                        lbl.set_rotation(30)
                        lbl.set_ha("right")
            self.ax.bar_label(bars, color=COLORS["text"], fontsize=8, padding=2)
        self.fig.tight_layout()
        self.canvas.draw_idle()

    def line(self, xs: list, ys: list, label_text: str = ""):
        self.ax.clear()
        self._style()
        if not xs:
            self._empty()
        else:
            self.ax.plot(xs, ys, color=COLORS["accent"], marker="o", markersize=3, linewidth=2)
            self.ax.fill_between(range(len(xs)), ys, color=COLORS["accent"], alpha=0.15)
            step = max(1, len(xs) // 6)
            self.ax.set_xticks(range(0, len(xs), step))
            self.ax.set_xticklabels([xs[i] for i in range(0, len(xs), step)])
            if label_text:
                self.ax.set_ylabel(label_text, color=COLORS["muted"], fontsize=8)
        self.fig.tight_layout()
        self.canvas.draw_idle()

    def donut(self, data: dict, colors: dict | None = None):
        self.ax.clear()
        self._style()
        data = {k: v for k, v in data.items() if v}
        if not data:
            self._empty()
        else:
            palette = ["#06b6d4", "#8b5cf6", "#f97316", "#22c55e", "#eab308", "#ec4899", "#3b82f6", "#94a3b8"]
            cols = [(colors or {}).get(k, palette[i % len(palette)]) for i, k in enumerate(data)]
            wedges, _ = self.ax.pie(list(data.values()), colors=cols, startangle=90,
                                    wedgeprops={"width": 0.38, "edgecolor": COLORS["panel"]})
            self.ax.legend(wedges, [f"{k} ({v})" for k, v in data.items()], loc="center left",
                           bbox_to_anchor=(1.0, 0.5), fontsize=7, frameon=False, labelcolor=COLORS["text"])
            self.ax.set_aspect("equal")
        self.fig.tight_layout()
        self.canvas.draw_idle()


# -------------------------------------------------------------- Dialogs
def confirm_authorization(parent, controller, target: str, tool: str) -> bool:
    ok, msg = controller.check_scope(target)
    if not ok:
        messagebox.showerror("Out of scope", f"{msg}\n\nTarget: {target}", parent=parent)
        return False
    answer = messagebox.askyesno(
        "Authorization required",
        "LEGAL NOTICE\n\nScanning systems without permission is illegal in most countries "
        "(e.g. IT Act 2000 Sec. 43/66 in India, CFAA in the USA, Computer Misuse Act in the UK).\n\n"
        f"Do you confirm that you OWN or have WRITTEN AUTHORIZATION to test:\n\n    {target}\n\nusing {tool}?\n\n"
        f"({msg})", icon="warning", parent=parent)
    if answer:
        controller.record_authorization(target, tool)
    return bool(answer)


class FormDialog:
    """Simple modal form. fields: (key, label, kind, default, options) kind in entry|password|text|option."""

    def __init__(self, parent, title: str, fields: list[tuple], ok_text: str = "Save"):
        self.result: dict | None = None
        self.win = ctk.CTkToplevel(parent)
        self.win.title(title)
        self.win.configure(fg_color=COLORS["bg"])
        self.win.transient(parent)
        self.win.resizable(False, False)
        self.widgets: dict = {}
        body = ctk.CTkFrame(self.win, fg_color=COLORS["bg"])
        body.pack(fill="both", expand=True, padx=18, pady=14)
        for i, f in enumerate(fields):
            key, text, kind = f[0], f[1], f[2]
            default = f[3] if len(f) > 3 else ""
            opts = f[4] if len(f) > 4 else []
            label(body, text, 12, "bold").grid(row=i, column=0, sticky="nw", pady=6, padx=(0, 10))
            if kind == "option":
                w = option(body, opts, width=320)
                w.set(default or opts[0])
            elif kind == "text":
                w = ctk.CTkTextbox(body, width=320, height=110, fg_color=COLORS["input"], font=font(12),
                                   text_color=COLORS["text"])
                if default:
                    w.insert("1.0", default)
            else:
                w = entry(body, width=320, show="*" if kind == "password" else "")
                if default:
                    w.insert(0, default)
            w.grid(row=i, column=1, sticky="ew", pady=6)
            self.widgets[key] = (kind, w)
        btns = ctk.CTkFrame(body, fg_color="transparent")
        btns.grid(row=len(fields), column=0, columnspan=2, sticky="e", pady=(12, 0))
        button(btns, "Cancel", self.win.destroy, "secondary", 100).pack(side="right", padx=4)
        button(btns, ok_text, self._ok, "primary", 100).pack(side="right", padx=4)
        self.win.bind("<Escape>", lambda _e: self.win.destroy())
        self.win.after(150, self._grab)
        parent.wait_window(self.win)

    def _grab(self):
        try:
            self.win.grab_set()
            self.win.focus_force()
        except tk.TclError:
            pass

    def _ok(self):
        out = {}
        for key, (kind, w) in self.widgets.items():
            out[key] = w.get("1.0", "end").strip() if kind == "text" else w.get().strip() if kind != "password" \
                else w.get()
        self.result = out
        self.win.destroy()


def ask_open_file(parent, title: str, types=(("All files", "*.*"),)) -> str:
    return filedialog.askopenfilename(parent=parent, title=title, filetypes=list(types)) or ""


def ask_save_file(parent, title: str, default_ext: str, types, initialfile: str = "") -> str:
    return filedialog.asksaveasfilename(parent=parent, title=title, defaultextension=default_ext,
                                        filetypes=list(types), initialfile=initialfile) or ""


def ask_directory(parent, title: str) -> str:
    return filedialog.askdirectory(parent=parent, title=title) or ""


# ------------------------------------------------------------- PageBase
class PageBase(ctk.CTkFrame):
    title = "Page"
    subtitle = ""
    refresh_ms = 0          # >0 enables periodic refresh while visible

    def __init__(self, master, app):
        super().__init__(master, fg_color=COLORS["bg"], corner_radius=0)
        self.app = app
        self.c = app.controller
        self.visible = False
        self._refresh_after = None
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.pack(fill="x", padx=20, pady=(16, 6))
        ctk.CTkLabel(head, text=self.title, font=font(22, "bold"), text_color=COLORS["text"], anchor="w").pack(
            side="left")
        if self.subtitle:
            ctk.CTkLabel(head, text="   " + self.subtitle, font=font(12), text_color=COLORS["muted"],
                         anchor="w").pack(side="left", pady=(6, 0))
        self.header_right = ctk.CTkFrame(head, fg_color="transparent")
        self.header_right.pack(side="right")
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=20, pady=(0, 14))
        self.build()

    # Subclasses implement these
    def build(self) -> None:
        raise NotImplementedError

    def refresh(self) -> None:
        pass

    def on_show(self) -> None:
        self.visible = True
        try:
            self.refresh()
        except Exception:  # noqa: BLE001
            from core.logger import get_logger
            get_logger("gui").exception("refresh failed for %s", self.title)
        if self.refresh_ms:
            self._schedule()

    def on_hide(self) -> None:
        self.visible = False
        if self._refresh_after:
            try:
                self.after_cancel(self._refresh_after)
            except tk.TclError:
                pass
            self._refresh_after = None

    def _schedule(self):
        self._refresh_after = self.after(self.refresh_ms, self._tick)

    def _tick(self):
        if not self.visible:
            return
        try:
            self.refresh()
        except Exception:  # noqa: BLE001
            from core.logger import get_logger
            get_logger("gui").exception("refresh failed for %s", self.title)
        self._schedule()

    # helpers
    def toast(self, text: str, kind: str = "info") -> None:
        self.app.set_status(text, kind)

    def error(self, title: str, exc) -> None:
        messagebox.showerror(title, str(exc), parent=self)

    def info(self, title: str, text: str) -> None:
        messagebox.showinfo(title, text, parent=self)
