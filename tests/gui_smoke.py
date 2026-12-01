"""
Headless GUI smoke test.

Installs a minimal fake `tkinter` (no display required) so that every page of
the real GUI code is constructed, refreshed and its main actions executed
against a real controller, database and the fake Kali tools. This catches
NameErrors / AttributeErrors / wrong controller calls in the GUI layer on CI
machines without a display. On a desktop simply run `python main.py`.

Usage: python tests/gui_smoke.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# ---------------------------------------------------------------- fake tk
_after: list = []
ERRORS: list = []
INFOS: list = []


class TclError(Exception):
    pass


class Var:
    def __init__(self, master=None, value=None):
        self._v = value

    def get(self):
        return self._v

    def set(self, v):
        self._v = v


class Widget:
    _n = 0

    def __init__(self, master=None, *args, **kw):
        Widget._n += 1
        self.master = master
        self._cfg = dict(kw)
        self._cfg.setdefault("bg", "#000")
        self.children = []
        self._text = ""
        if master is not None and hasattr(master, "children"):
            master.children.append(self)

    def configure(self, **kw):
        self._cfg.update(kw)
    config = configure

    def cget(self, k):
        return self._cfg.get(k, "")

    def __getitem__(self, k):
        if k == "menu":
            return Widget(self)
        return self._cfg.get(k)

    def __setitem__(self, k, v):
        self._cfg[k] = v

    def after(self, ms, fn=None, *a):
        if fn:
            _after.append((fn, a))
        return f"after#{len(_after)}"

    def after_cancel(self, _id):
        pass

    def bind(self, *a, **k):
        pass

    def __getattr__(self, name):
        # pack/grid/place/title/geometry/... -> no-op
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *a, **k: None

    def winfo_exists(self):
        return True

    def destroy(self):
        pass

    def wait_window(self, *_a):
        pass

    def update_idletasks(self):
        pass


class Entry(Widget):
    def get(self, *a):
        return self._text

    def insert(self, idx, text):
        self._text = (self._text + str(text)) if idx in ("end",) else str(text) + self._text

    def delete(self, a, b=None):
        self._text = ""


class Text(Widget):
    def insert(self, idx, text, *tags):
        self._text += str(text)

    def get(self, a="1.0", b="end"):
        return self._text

    def delete(self, a, b=None):
        self._text = ""

    def index(self, i):
        return f"{self._text.count(chr(10)) + 1}.0"

    def tag_config(self, *a, **k):
        pass


class OptionMenu(Widget):
    def __init__(self, master, var, *values, command=None):
        super().__init__(master)
        self.var = var


class Checkbutton(Widget):
    pass


class Treeview(Widget):
    def __init__(self, master=None, **kw):
        super().__init__(master, **kw)
        self._items: dict = {}
        self._order: list = []
        self._sel: tuple = ()

    def heading(self, *a, **k):
        pass

    def column(self, *a, **k):
        pass

    def tag_configure(self, *a, **k):
        pass

    def insert(self, parent, index, iid=None, values=(), tags=()):
        self._items[iid] = values
        self._order.append(iid)
        return iid

    def delete(self, *iids):
        for i in iids:
            self._items.pop(i, None)
            if i in self._order:
                self._order.remove(i)

    def get_children(self, *a):
        return tuple(self._order)

    def selection(self):
        return self._sel

    def selection_add(self, iid):
        self._sel = self._sel + (iid,)

    def yview(self, *a):
        return (0.0, 1.0)

    def yview_moveto(self, *a):
        pass

    def see(self, *a):
        pass


class Notebook(Widget):
    def add(self, child, **kw):
        pass

    def select(self, *a):
        return "tab0"

    def index(self, *a):
        return 0


def _install_fake_tk():
    tk = types.ModuleType("tkinter")
    for name in ("Tk", "Toplevel", "Frame", "Label", "Button", "Canvas", "Scrollbar", "Menu"):
        setattr(tk, name, type(name, (Widget,), {}))
    tk.Entry = Entry
    tk.Text = Text
    tk.OptionMenu = OptionMenu
    tk.Checkbutton = Checkbutton
    tk.StringVar = tk.IntVar = tk.BooleanVar = Var
    tk.TclError = TclError
    ttk = types.ModuleType("tkinter.ttk")
    ttk.Treeview = Treeview
    ttk.Scrollbar = type("Scrollbar", (Widget,), {})
    ttk.Progressbar = type("Progressbar", (Widget,), {})
    ttk.Notebook = Notebook

    class Style:
        def __init__(self, *a):
            pass

        def __getattr__(self, n):
            return lambda *a, **k: None
    ttk.Style = Style
    mb = types.ModuleType("tkinter.messagebox")
    mb.showerror = lambda title, msg="", **k: ERRORS.append((title, str(msg)))
    mb.showinfo = lambda title, msg="", **k: INFOS.append((title, str(msg)))
    mb.showwarning = mb.showinfo
    mb.askyesno = lambda *a, **k: True
    fd = types.ModuleType("tkinter.filedialog")
    fd.askopenfilename = lambda **k: ""
    fd.asksaveasfilename = lambda **k: ""
    fd.askdirectory = lambda **k: ""
    tk.ttk, tk.messagebox, tk.filedialog = ttk, mb, fd
    sys.modules.update({"tkinter": tk, "tkinter.ttk": ttk, "tkinter.messagebox": mb, "tkinter.filedialog": fd})
    # matplotlib Tk backend needs real Tk -> replace with an Agg canvas wrapper
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    bk = types.ModuleType("matplotlib.backends.backend_tkagg")

    class FigureCanvasTkAgg(FigureCanvasAgg):
        def __init__(self, fig, master=None):
            super().__init__(fig)

        def get_tk_widget(self):
            return Widget()

        def draw_idle(self):
            self.draw()
    bk.FigureCanvasTkAgg = FigureCanvasTkAgg
    sys.modules["matplotlib.backends.backend_tkagg"] = bk
    sys.modules["customtkinter"] = None  # force the compat fallback path


def pump(seconds: float = 0.5):
    """Run scheduled after() callbacks and wait for background tasks."""
    end = time.time() + seconds
    while time.time() < end:
        batch = list(_after)
        _after.clear()
        for fn, a in batch[:2000]:
            try:
                fn(*a)
            except Exception as exc:  # noqa: BLE001
                ERRORS.append(("after-callback", repr(exc)))
                import traceback
                traceback.print_exc()
        time.sleep(0.05)


def main() -> int:
    _install_fake_tk()
    os.environ["PATH"] = f"{ROOT / 'tests' / 'fake_tools'}{os.pathsep}{os.environ['PATH']}"
    tmp = tempfile.mkdtemp()
    os.environ["MINISOC_DB"] = str(Path(tmp) / "gui.db")
    from core.config import SAMPLE_LOGS_DIR, SAMPLE_PCAP_PATH
    from core.controller import AppController
    from gui.app import MiniSOCApp

    c = AppController(db_path=Path(tmp) / "gui.db")
    app = MiniSOCApp(c)
    # login screen: first run creates admin
    app.login.user.insert(0, "admin")
    app.login.pw.insert(0, "SuperSecret1")
    app.login.pw2.insert(0, "SuperSecret1")
    app.login.submit()
    assert c.current_user and c.current_user["username"] == "admin", "login failed"
    pump(1.5)

    keys = ["dashboard", "network", "nmap", "wireshark", "ioc", "vuln", "osint", "logs", "alerts", "reports",
            "settings"]
    for k in keys:
        app.show_page(k)
        pump(0.3)
        print(f"  page {k:<10} OK")
    p = app.pages

    # --- Nmap
    app.show_page("nmap")
    p["nmap"].target.insert(0, "192.168.56.20")
    p["nmap"].start()
    pump(3)
    assert p["nmap"].t_res.rows(), "nmap results empty"
    print(f"  nmap scan -> {len(p['nmap'].t_res.rows())} rows")

    # --- Web scanner
    app.show_page("vuln")
    v = p["vuln"]
    v.url.insert(0, "http://target.lab")
    for cb in v.tool_cb.values():
        cb.var.set(1)
    v.start()
    pump(4)
    assert v.t_f.rows(), "no web findings"
    print(f"  web scan -> {len(v.t_f.rows())} findings")

    # --- OSINT
    app.show_page("osint")
    o = p["osint"]
    o.domain.insert(0, "example.com")
    o.cb_crt.var.set(0)
    o.cb_whois.var.set(0)
    o.cb_dns.var.set(0)
    o.start()
    pump(3)
    assert o.t_email.rows(), "no osint emails"
    print(f"  osint -> {len(o.t_email.rows())} emails")

    # --- IOC
    app.show_page("ioc")
    i = p["ioc"]
    i.whois.var.set(0)
    i.ioc.insert(0, "hxxp://203.0.113.9:8081/secure-login/update.exe")
    i.analyze()
    pump(3)
    assert i.t_hist.rows(), "ioc history empty"
    print(f"  ioc -> {i.v_level.cget('text')}")

    # --- Wireshark offline + interfaces
    app.show_page("wireshark")
    w = p["wireshark"]
    pump(1)
    w.analyze_file(str(SAMPLE_PCAP_PATH))
    pump(3)
    assert w.t_pk.rows(), "pcap packets empty"
    print(f"  pcap -> {len(w.t_pk.rows())} packets, {len(w.t_det.rows())} detections")
    if w.t_pk.rows():
        w._show_packet([w.t_pk.rows()[0]])

    # --- Log monitor with demo logs
    app.show_page("logs")
    lp = p["logs"]
    lp.add_samples()
    lp.start()
    pump(4)
    lp.refresh()
    assert lp.t_ev.rows(), "no log events"
    lp.stop()
    print(f"  logs -> {len(lp.t_ev.rows())} events")

    # --- Network monitor (psutil)
    app.show_page("network")
    n = p["network"]
    n.engine.set("psutil (connections)")
    n.start()
    pump(3)
    n.stop()
    n.refresh_connections()
    print(f"  network -> engine {c.network.engine}, {len(n.t_conn.rows())} sockets")

    # --- Alerts & incidents
    app.show_page("alerts")
    ap = p["alerts"]
    ap.refresh()
    rows = ap.alerts.table.rows()
    assert rows, "no alerts"
    ap.alerts.table.tree._sel = tuple(list(ap.alerts.table._rows)[:2])
    ap.alerts.set_status("Acknowledged")
    inc_rows = ap.incidents.table.rows()
    if inc_rows:
        ap.incidents.select(inc_rows[0]["id"])
        ap.incidents.note_entry.insert(0, "Checked firewall logs")
        ap.incidents.add_note()
        ap.incidents.d_status.set("Investigating")
        ap.incidents.save()
    print(f"  alerts -> {len(rows)} alerts, {len(inc_rows)} incidents")

    # --- Reports
    app.show_page("reports")
    r = p["reports"]
    r.generate()
    pump(6)
    assert c.db.list_reports(), "report not generated"
    print(f"  report -> {c.db.list_reports()[0]['file_path']}")

    # --- Settings
    app.show_page("settings")
    s = p["settings"]
    s.recheck()
    pump(2)
    s.save_general()
    s.save_scope()

    # --- Dashboard final refresh
    app.show_page("dashboard")
    pump(1)
    d = p["dashboard"]
    print(f"  dashboard -> critical={d.cards['critical'].value.cget('text')} high={d.cards['high'].value.cget('text')}"
          f" incidents={d.cards['incidents'].value.cget('text')}")

    app.exit_app()
    unexpected = [e for e in ERRORS if e[0] not in ("Out of scope",)]
    if unexpected:
        print("\nGUI errors reported:")
        for e in unexpected:
            print("  ", e)
        return 1
    print("\nGUI smoke test PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
