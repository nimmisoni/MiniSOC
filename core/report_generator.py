"""
PDF security report generation (ReportLab + Pandas + Matplotlib).
"""
from __future__ import annotations

import io
import json
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg", force=False)
from matplotlib.backends.backend_agg import FigureCanvasAgg  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.enums import TA_CENTER  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import cm  # noqa: E402
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,  # noqa: E402
                                Spacer, Table, TableStyle)
from xml.sax.saxutils import escape  # noqa: E402

from core.config import APP_FULL_NAME, APP_VERSION, REPORTS_DIR, SEVERITY_RANK  # noqa: E402
from core.database import Database, ago  # noqa: E402
from core.logger import get_logger  # noqa: E402
from core.validators import safe_filename  # noqa: E402

log = get_logger("reports")

PERIODS = {"Last 24 hours": {"hours": 24}, "Last 7 days": {"days": 7}, "Last 30 days": {"days": 30},
           "All time": None}
SECTIONS = ["Executive Summary", "Alerts", "Incidents", "Network Monitoring", "Scan Results",
            "Vulnerability Findings", "IOC Investigations", "Log Analysis", "Recommendations"]
SEV_COLORS = {"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#2563eb", "Info": "#6b7280",
              "Unknown": "#6b7280"}

RECOMMENDATIONS = {
    "Brute Force Attack": "Enforce account lockout (fail2ban / Windows lockout policy), require MFA and disable "
                          "password authentication for SSH in favour of keys.",
    "Port Scan": "Review perimeter firewall rules, rate-limit inbound connection attempts and deploy an IDS "
                 "(Suricata/Snort) to block scanning sources.",
    "Exposed Service": "Close or restrict high-risk services (Telnet, SMB, RDP, databases) to trusted networks/VPN "
                       "only and patch them.",
    "Web Vulnerability": "Patch the affected web components, remove default/test content and place the "
                         "application behind a Web Application Firewall.",
    "SQL Injection Attempt": "Use parameterised queries / ORM, validate input server-side and enable WAF SQLi rules.",
    "Cross-Site Scripting Attempt": "Apply output encoding, a strict Content-Security-Policy and input validation.",
    "Path Traversal Attempt": "Canonicalise file paths, deny '../' sequences and run the web server with least "
                              "privilege.",
    "Command Injection Attempt": "Never pass user input to shell commands; use allow-lists and safe APIs.",
    "Malicious IOC": "Block confirmed malicious IPs/domains at the firewall, proxy and DNS resolver, then hunt for "
                     "other hosts that contacted them.",
    "Watchlisted IP": "Isolate hosts communicating with known-malicious infrastructure and investigate for "
                      "compromise.",
    "DNS Tunneling": "Restrict outbound DNS to internal resolvers, enable DNS query logging and inspect long or "
                     "high-entropy queries.",
    "DNS Exfiltration": "Block the destination domain at the DNS resolver, identify the client process and check "
                        "for data loss.",
    "SYN Flood":"Enable SYN cookies, configure rate limiting and consider upstream DDoS protection.",
    "ICMP Flood": "Rate-limit ICMP at the network edge.",
    "Cleartext Protocol": "Replace FTP/Telnet/POP3/IMAP with encrypted alternatives (SFTP, SSH, POP3S, IMAPS).",
    "Cleartext Credentials": "Enforce HTTPS (HSTS) for every authenticated web application.",
    "ARP Spoofing": "Enable Dynamic ARP Inspection / port security on switches and monitor ARP tables.",
    "Suspicious Port": "Investigate processes using known backdoor/C2 ports and block those ports at the firewall.",
    "Security Scanner Detected": "Confirm whether the scan was authorised; block unauthorised scanning IPs.",
    "Web Directory Brute Force": "Rate-limit requests per client and remove unused/sensitive files from web roots.",
    "Windows Audit Log Cleared (1102)": "Treat audit log clearing as a likely compromise - start incident response.",
    "Large Data Transfer": "Verify large outbound transfers against business need (possible exfiltration); "
                          "consider DLP controls.",
}
GENERAL_RECS = [
    "Keep operating systems, web servers and security tools patched and updated.",
    "Run authorised vulnerability scans regularly and track remediation of High/Critical findings.",
    "Centralise logs and retain them long enough for investigations (90+ days recommended).",
    "Configure threat-intelligence API keys in MiniSOC to confirm suspicious indicators.",
    "Review and close open incidents with documented root cause and lessons learned.",
]


def _since(period: str) -> str:
    spec = PERIODS.get(period)
    return ago(**spec) if spec else "0000-00-00 00:00:00"


class ReportGenerator:
    def __init__(self, db: Database):
        self.db = db
        ss = getSampleStyleSheet()
        self.h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=colors.HexColor("#0f172a"), spaceAfter=8)
        self.h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0e7490"), spaceBefore=10)
        self.body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9.5, leading=13)
        self.small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=7.5, leading=9.5)
        self.small_bold = ParagraphStyle("smallb", parent=self.small, fontName="Helvetica-Bold",
                                         textColor=colors.white)
        self.title = ParagraphStyle("title", parent=ss["Title"], fontSize=26, leading=32,
                                    textColor=colors.HexColor("#0f172a"))
        self.center = ParagraphStyle("center", parent=self.body, alignment=TA_CENTER)

    # ----------------------------------------------------------- data
    def collect(self, period: str) -> dict:
        since = _since(period)
        db = self.db
        q = db.read_sql_dataframe
        data = {
            "alerts": q("SELECT id, timestamp, severity, category, source_module, src_ip, dst_ip, description, "
                        "status, count, incident_id FROM alerts WHERE timestamp >= ? ORDER BY id DESC", (since,)),
            "incidents": q("SELECT * FROM incidents WHERE updated_at >= ? OR status != 'Resolved' ORDER BY id DESC",
                           (since,)),
            "scans": q("SELECT id, tool, scan_type, target, started_at, finished_at, status, summary FROM scan_results"
                       " WHERE started_at >= ? ORDER BY id DESC", (since,)),
            "findings": q("SELECT id, scan_id, timestamp, tool, target, title, severity, description, reference "
                          "FROM vulnerability_findings WHERE timestamp >= ?", (since,)),
            "iocs": q("SELECT timestamp, ioc_value, ioc_type, risk_level, risk_score, verdict, confirmed_malicious "
                      "FROM ioc_analysis WHERE timestamp >= ? ORDER BY id DESC", (since,)),
            "net": q("SELECT event_type, protocol, src_ip, dst_ip, severity, description, length FROM network_events"
                     " WHERE timestamp >= ?", (since,)),
            "logs": q("SELECT rule, severity, src_ip, username, message FROM log_events WHERE timestamp >= ?",
                      (since,)),
            "captures": q("SELECT started_at, interface, packet_count, status, file_path FROM packet_captures "
                          "WHERE started_at >= ? ORDER BY id DESC", (since,)),
        }
        import pandas as pd
        for df in data.values():
            # Empty text cells come back from SQLite/pandas as NaN (a float); make them None so "x or ''" works.
            for col in df.columns:
                if not pd.api.types.is_numeric_dtype(df[col]) or df[col].isna().all():
                    df[col] = df[col].astype(object).where(df[col].notna(), None)
        for key in ("findings",):
            df = data[key]
            if not df.empty:
                df["_rank"] = df["severity"].map(lambda s: -SEVERITY_RANK.get(s, 0))
                data[key] = df.sort_values(["_rank", "id"], ascending=[True, False]).drop(columns="_rank")
        return data

    # --------------------------------------------------------- charts
    @staticmethod
    def _fig_to_image(fig: Figure, width_cm: float, height_cm: float) -> Image:
        buf = io.BytesIO()
        FigureCanvasAgg(fig)
        fig.savefig(buf, format="png", dpi=150, bbox_inches="tight")
        buf.seek(0)
        return Image(buf, width=width_cm * cm, height=height_cm * cm)

    def _bar_chart(self, counts: dict, title: str, color_map: dict | None = None) -> Image | None:
        if not counts or not sum(counts.values()):
            return None
        fig = Figure(figsize=(6, 2.6))
        ax = fig.add_subplot(111)
        labels = list(counts.keys())
        vals = [counts[k] for k in labels]
        cols = [(color_map or {}).get(k, "#0e7490") for k in labels]
        bars = ax.bar(labels, vals, color=cols)
        ax.bar_label(bars, fontsize=8)
        ax.set_title(title, fontsize=10)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(labelsize=8)
        if len(labels) > 5:
            for lbl in ax.get_xticklabels():
                lbl.set_rotation(30)
                lbl.set_ha("right")
        return self._fig_to_image(fig, 15, 6.5)

    # -------------------------------------------------------- helpers
    def _p(self, text, style=None) -> Paragraph:
        return Paragraph(escape(str(text if text is not None else "")), style or self.small)

    def _table(self, header: list[str], rows: list[list], widths: list[float], sev_col: int | None = None) -> Table:
        data = [[Paragraph(escape(h), self.small_bold) for h in header]]
        for r in rows:
            data.append([self._p(c) for c in r])
        t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]
        if sev_col is not None:
            for i, r in enumerate(rows, start=1):
                c = SEV_COLORS.get(str(r[sev_col]))
                if c:
                    style.append(("BACKGROUND", (sev_col, i), (sev_col, i), colors.HexColor(c)))
                    style.append(("TEXTCOLOR", (sev_col, i), (sev_col, i), colors.white))
        t.setStyle(TableStyle(style))
        return t

    @staticmethod
    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(1.5 * cm, 1 * cm, f"{APP_FULL_NAME} v{APP_VERSION} - CONFIDENTIAL")
        canvas.drawRightString(A4[0] - 1.5 * cm, 1 * cm, f"Page {doc.page}")
        canvas.restoreState()

    # ----------------------------------------------------------- main
    def generate(self, title: str, period: str, sections: list[str], analyst: str, user_id=None,
                 output_dir: Path = REPORTS_DIR) -> tuple[str, str]:
        output_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = output_dir / f"{safe_filename(title, 'MiniSOC_Report')}_{stamp}.pdf"
        data = self.collect(period)
        story: list = []
        sections = sections or SECTIONS

        # ---- cover
        story += [Spacer(1, 4 * cm), Paragraph(escape(title), self.title), Spacer(1, 0.6 * cm),
                  Paragraph(escape(APP_FULL_NAME), self.center), Spacer(1, 1.2 * cm)]
        meta = [["Reporting period", period], ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
                ["Prepared by", analyst], ["Classification", "Confidential - internal use"]]
        mt = Table([[self._p(a, self.body), self._p(b, self.body)] for a, b in meta], colWidths=[5 * cm, 9 * cm])
        mt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#94a3b8")),
                                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0"))]))
        story += [mt, PageBreak()]

        alerts, incidents, findings = data["alerts"], data["incidents"], data["findings"]
        sev_counts = {s: int((alerts["severity"] == s).sum()) if not alerts.empty else 0
                      for s in ("Critical", "High", "Medium", "Low")}
        fsev = {s: int((findings["severity"] == s).sum()) if not findings.empty else 0
                for s in ("Critical", "High", "Medium", "Low", "Info")}
        open_inc = int((incidents["status"] != "Resolved").sum()) if not incidents.empty else 0
        mal_iocs = int(data["iocs"]["confirmed_malicious"].sum()) if not data["iocs"].empty else 0

        if "Executive Summary" in sections:
            story.append(Paragraph("1. Executive Summary", self.h1))
            risk = ("CRITICAL" if sev_counts["Critical"] else "HIGH" if sev_counts["High"] or fsev["High"]
                    or fsev["Critical"] else "MODERATE" if sev_counts["Medium"] or fsev["Medium"] else "LOW")
            story.append(Paragraph(
                f"During the period <b>{escape(period)}</b> MiniSOC recorded <b>{len(alerts)}</b> alerts "
                f"({sev_counts['Critical']} critical, {sev_counts['High']} high), <b>{len(incidents)}</b> incidents "
                f"({open_inc} still open), <b>{len(data['scans'])}</b> security scans producing "
                f"<b>{len(findings)}</b> findings, and <b>{len(data['iocs'])}</b> IOC investigations "
                f"({mal_iocs} confirmed malicious). Overall risk posture: <b>{risk}</b>.", self.body))
            kpi = [["Metric", "Value"], ["Total alerts", len(alerts)], ["Critical / High alerts",
                   f"{sev_counts['Critical']} / {sev_counts['High']}"], ["Open incidents", open_inc],
                   ["Scans executed", len(data["scans"])], ["Vulnerability findings (High+)",
                   fsev["Critical"] + fsev["High"]], ["Network events", len(data["net"])],
                   ["Log security events", len(data["logs"])], ["Malicious IOCs (confirmed)", mal_iocs]]
            story += [Spacer(1, 6), self._table(kpi[0], kpi[1:], [8, 6])]
            img = self._bar_chart(sev_counts, "Alerts by severity", SEV_COLORS)
            if img:
                story += [Spacer(1, 8), img]

        if "Alerts" in sections:
            story += [PageBreak(), Paragraph("2. Security Alerts", self.h1)]
            if alerts.empty:
                story.append(Paragraph("No alerts were raised in this period.", self.body))
            else:
                cat = alerts["category"].value_counts().head(8).to_dict()
                img = self._bar_chart(cat, "Top alert categories")
                if img:
                    story.append(img)
                rows = [[r.timestamp, r.severity, r.category, r.src_ip or "-", r.description[:220], r.status,
                         r["count"]] for _, r in alerts.head(60).iterrows()]
                story.append(self._table(["Time", "Severity", "Category", "Source", "Description", "Status", "#"],
                                         rows, [2.6, 1.6, 2.6, 2.2, 6.0, 1.6, 0.8], sev_col=1))
                if len(alerts) > 60:
                    story.append(Paragraph(f"... {len(alerts) - 60} more alerts omitted (export CSV for full "
                                           f"list).", self.small))

        if "Incidents" in sections:
            story += [PageBreak(), Paragraph("3. Incident History", self.h1)]
            if incidents.empty:
                story.append(Paragraph("No incidents recorded.", self.body))
            else:
                st = incidents["status"].value_counts().to_dict()
                story.append(Paragraph(", ".join(f"{k}: {v}" for k, v in st.items()), self.body))
                for _, inc in incidents.head(25).iterrows():
                    notes = self.db.list_incident_notes(int(inc["id"]))
                    block = [Paragraph(f"<b>INC-{int(inc['id']):04d}</b> - {escape(str(inc['title']))}", self.h2),
                             self._table(["Severity", "Status", "Created", "Updated", "Assigned"],
                                         [[inc["severity"], inc["status"], inc["created_at"], inc["updated_at"],
                                           inc["assigned_to"] or "-"]], [2.2, 2.2, 3.6, 3.6, 5.4], sev_col=0)]
                    if inc.get("description"):
                        block.append(Paragraph(escape(str(inc["description"])[:600]), self.small))
                    if notes:
                        block.append(self._table(["Note time", "Analyst", "Note"],
                                                 [[n["timestamp"], n["author"], n["note"][:500]] for n in notes[-8:]],
                                                 [3, 2.5, 11.5]))
                    story.append(KeepTogether(block))

        if "Network Monitoring" in sections:
            story += [PageBreak(), Paragraph("4. Network Monitoring Summary", self.h1)]
            net = data["net"]
            if net.empty:
                story.append(Paragraph("No network monitoring data in this period.", self.body))
            else:
                ps = net[net["event_type"] == "protocol_stats"]
                if not ps.empty:
                    proto = ps.groupby("protocol")["length"].sum().sort_values(ascending=False).head(10).to_dict()
                    img = self._bar_chart({k: int(v) for k, v in proto.items()}, "Packets by protocol")
                    if img:
                        story.append(img)
                types = net["event_type"].value_counts().to_dict()
                story.append(self._table(["Event type", "Count"], [[k, v] for k, v in types.items()], [8, 4]))
                det = net[net["event_type"] == "detection"]
                if not det.empty:
                    story += [Paragraph("Traffic detections", self.h2),
                              self._table(["Severity", "Source", "Destination", "Detection"],
                                          [[r.severity, r.src_ip, r.dst_ip, r.description[:200]]
                                           for _, r in det.head(40).iterrows()], [2, 3, 3, 9.4], sev_col=0)]
            if not data["captures"].empty:
                story += [Paragraph("Packet captures (TShark)", self.h2),
                          self._table(["Started", "Interface", "Packets", "Status", "File"],
                                      [[r.started_at, r.interface, r.packet_count, r.status, r.file_path]
                                       for _, r in data["captures"].head(20).iterrows()], [3, 2.5, 1.8, 2, 8.1])]

        if "Scan Results" in sections:
            story += [PageBreak(), Paragraph("5. Scan Information", self.h1)]
            scans = data["scans"]
            if scans.empty:
                story.append(Paragraph("No scans executed in this period.", self.body))
            else:
                story.append(self._table(["ID", "Tool", "Type", "Target", "Started", "Status", "Summary"],
                                         [[r.id, r.tool, r.scan_type, r.target, r.started_at, r.status,
                                           (r.summary or "")[:160]] for _, r in scans.head(50).iterrows()],
                                         [1, 1.8, 2.5, 3.2, 2.8, 1.8, 4.3]))

        if "Vulnerability Findings" in sections:
            story += [PageBreak(), Paragraph("6. Vulnerability Findings", self.h1)]
            if findings.empty:
                story.append(Paragraph("No findings recorded.", self.body))
            else:
                img = self._bar_chart(fsev, "Findings by severity", SEV_COLORS)
                if img:
                    story.append(img)
                important = findings[findings["severity"] != "Info"]
                show = important if not important.empty else findings
                story.append(self._table(["Severity", "Tool", "Target", "Finding", "Reference"],
                                         [[r.severity, r.tool, r.target, r.title[:200], (r.reference or "")[:80]]
                                          for _, r in show.head(80).iterrows()], [1.8, 1.8, 3.6, 7.2, 3], sev_col=0))
                info_n = int((findings["severity"] == "Info").sum())
                if info_n and not important.empty:
                    story.append(Paragraph(f"{info_n} informational findings omitted.", self.small))

        if "IOC Investigations" in sections:
            story += [PageBreak(), Paragraph("7. IOC Investigation Results", self.h1)]
            iocs = data["iocs"]
            if iocs.empty:
                story.append(Paragraph("No IOC investigations in this period.", self.body))
            else:
                story.append(Paragraph("Only indicators confirmed by external threat intelligence are marked as "
                                       "malicious; heuristic results are labelled unconfirmed.", self.small))
                story.append(self._table(["Time", "Type", "Indicator", "Risk", "Score", "Verdict"],
                                         [[r.timestamp, r.ioc_type, r.ioc_value[:60], r.risk_level, r.risk_score,
                                           r.verdict[:200]] for _, r in iocs.head(60).iterrows()],
                                         [2.6, 1.3, 4, 1.6, 1.1, 6.8], sev_col=3))

        if "Log Analysis" in sections:
            story += [PageBreak(), Paragraph("8. Log Monitoring & Analysis", self.h1)]
            logs = data["logs"]
            if logs.empty:
                story.append(Paragraph("No log security events in this period.", self.body))
            else:
                rules = logs["rule"].value_counts().head(10).to_dict()
                img = self._bar_chart(rules, "Top log detection rules")
                if img:
                    story.append(img)
                ips = logs[logs["src_ip"].fillna("") != ""]["src_ip"].value_counts().head(10)
                if not ips.empty:
                    story += [Paragraph("Top source IPs in logs", self.h2),
                              self._table(["Source IP", "Events"], [[k, int(v)] for k, v in ips.items()], [6, 3])]

        if "Recommendations" in sections:
            story += [PageBreak(), Paragraph("9. Recommendations", self.h1)]
            cats = set(alerts["category"].unique()) if not alerts.empty else set()
            if not data["logs"].empty:
                cats |= set(data["logs"]["rule"].unique())
            if not findings.empty and (fsev["High"] or fsev["Critical"]):
                cats.add("Web Vulnerability")
            recs = [(c, RECOMMENDATIONS[c]) for c in sorted(cats) if c in RECOMMENDATIONS]
            n = 1
            for cat, rec in recs:
                story.append(Paragraph(f"<b>{n}. {escape(cat)}:</b> {escape(rec)}", self.body))
                n += 1
            story.append(Paragraph("General security hygiene", self.h2))
            for rec in GENERAL_RECS:
                story.append(Paragraph(f"&bull; {escape(rec)}", self.body))

        doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm,
                                topMargin=1.5 * cm, bottomMargin=1.6 * cm, title=title, author=analyst)
        doc.build(story, onFirstPage=self._footer, onLaterPages=self._footer)
        summary = (f"{len(alerts)} alerts, {len(incidents)} incidents, {len(findings)} findings, "
                   f"{len(data['iocs'])} IOCs")
        self.db.add_report(title, str(path), "PDF", period, analyst, summary, user_id)
        log.info("Report generated: %s", path)
        return str(path), summary

    # -------------------------------------------------------------- CSV
    EXPORTS = {
        "Alerts": "SELECT * FROM alerts ORDER BY id DESC",
        "Incidents": "SELECT * FROM incidents ORDER BY id DESC",
        "Vulnerability Findings": "SELECT * FROM vulnerability_findings ORDER BY id DESC",
        "IOC Analysis": "SELECT id, timestamp, ioc_value, ioc_type, risk_level, risk_score, verdict, "
                        "confirmed_malicious, sources FROM ioc_analysis ORDER BY id DESC",
        "Scan Results": "SELECT id, tool, scan_type, target, command, started_at, finished_at, status, summary "
                        "FROM scan_results ORDER BY id DESC",
        "Network Events": "SELECT * FROM network_events ORDER BY id DESC",
        "Log Events": "SELECT * FROM log_events ORDER BY id DESC",
    }

    def export_csv(self, dataset: str, path: str) -> int:
        df = self.db.read_sql_dataframe(self.EXPORTS[dataset])
        df.to_csv(path, index=False)
        return len(df)


def details_text(details_json: str) -> str:
    try:
        return json.dumps(json.loads(details_json), indent=2)
    except (TypeError, json.JSONDecodeError):
        return str(details_json)
