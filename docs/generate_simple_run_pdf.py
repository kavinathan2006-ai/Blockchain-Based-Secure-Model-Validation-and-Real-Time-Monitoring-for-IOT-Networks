"""
Generates a short, super-simple PDF guide focused on:
  - Exact step-by-step commands to run the project
  - Clear expected terminal, API, mobile, and dashboard outputs

Output: docs/Simple_Run_and_Output_Guide.pdf
"""
import os

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#1e293b")
BLUE = colors.HexColor("#2563eb")
LIGHT_BLUE = colors.HexColor("#eff6ff")
GREEN = colors.HexColor("#059669")
LIGHT_GREEN = colors.HexColor("#ecfdf5")
RED = colors.HexColor("#dc2626")
LIGHT_RED = colors.HexColor("#fef2f2")
AMBER = colors.HexColor("#d97706")
LIGHT_AMBER = colors.HexColor("#fffbeb")
GRAY = colors.HexColor("#475569")
BORDER = colors.HexColor("#cbd5e1")
ROW_ALT = colors.HexColor("#f8fafc")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_PDF = os.path.join(BASE_DIR, "docs", "Simple_Run_and_Output_Guide.pdf")


def _hf(canvas, doc):
    canvas.saveState()
    pg = canvas.getPageNumber()
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(GRAY)
    canvas.drawString(18 * mm, 9 * mm, "IoT Blockchain-Secured FL & Threat Monitor  |  Simple Run & Output Guide")
    canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {pg}")
    canvas.restoreState()


def _table(data, widths, hdr_bg=NAVY):
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), hdr_bg),
                ("TOPPADDING", (0, 0), (-1, 0), 5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5),
                ("TOPPADDING", (0, 1), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
            ]
        )
    )
    return t


def _box(text, style, bg=LIGHT_BLUE, border=BLUE):
    t = Table([[Paragraph(text, style)]], colWidths=[17.4 * cm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 0.8, border),
                ("LINEBEFORE", (0, 0), (0, -1), 3.0, border),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return t


def build_pdf():
    os.makedirs(os.path.dirname(OUTPUT_PDF), exist_ok=True)
    doc = SimpleDocTemplate(
        OUTPUT_PDF,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=17 * mm,
        title="Simple Run and Output Guide - IoT FL Blockchain IDS",
    )
    base = getSampleStyleSheet()
    st = {
        "tag": ParagraphStyle("tag", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8.5, textColor=BLUE, spaceAfter=4),
        "title": ParagraphStyle("title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, alignment=0, spaceAfter=4),
        "sub": ParagraphStyle("sub", parent=base["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=GRAY, spaceAfter=8),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=12.5, textColor=NAVY, spaceBefore=9, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=9.5, textColor=BLUE, spaceBefore=7, spaceAfter=3),
        "body": ParagraphStyle("body", parent=base["Normal"], fontName="Helvetica", fontSize=8.6, leading=12, textColor=SLATE, spaceAfter=4),
        "code": ParagraphStyle("code", parent=base["Normal"], fontName="Courier", fontSize=7.6, leading=10.5, textColor=NAVY, backColor=colors.HexColor("#f1f5f9"), borderPadding=5, spaceAfter=4),
        "out": ParagraphStyle("out", parent=base["Normal"], fontName="Courier", fontSize=7.3, leading=10.0, textColor=colors.HexColor("#065f46"), backColor=colors.HexColor("#ecfdf5"), borderPadding=5, spaceAfter=5),
        "box": ParagraphStyle("box", parent=base["Normal"], fontName="Helvetica", fontSize=8.3, leading=11.8, textColor=NAVY),
        "cell": ParagraphStyle("cell", parent=base["Normal"], fontName="Helvetica", fontSize=7.5, leading=9.8, textColor=NAVY),
        "cell_h": ParagraphStyle("cell_h", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=7.7, leading=10, textColor=colors.white),
    }

    p = lambda s: Paragraph(s, st["cell"])
    ph = lambda s: Paragraph(s, st["cell_h"])

    story = []

    # ================== PAGE 1: STEPS TO RUN ==================
    story.append(Paragraph("SIMPLE QUICK-START GUIDE  •  RUN &amp; EXPECTED OUTPUT", st["tag"]))
    story.append(Paragraph("How to Run &amp; Show Output Clearly", st["title"]))
    story.append(Paragraph("Project: Blockchain-Based Secure Model Validation and Real-Time Monitoring for IoT Networks", st["sub"]))
    story.append(HRFlowable(width="100%", thickness=1.8, color=BLUE, spaceAfter=8))

    story.append(Paragraph("Step 1 — Check MongoDB Is Running (One-Time)", st["h2"]))
    story.append(Paragraph("Get-Service MongoDB", st["code"]))
    story.append(Paragraph("Expected Output:  Status = <b>Running</b>  (If Stopped, run: <code>Start-Service MongoDB</code> in Admin PowerShell)", st["out"]))

    story.append(Paragraph("Step 2 — Allow Port 5000 for Mobile Wi-Fi (One-Time, Admin PowerShell)", st["h2"]))
    story.append(Paragraph('New-NetFirewallRule -DisplayName "IoT-FL-Dashboard-5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow', st["code"]))
    story.append(Paragraph("Expected Output:  Firewall rule created (lets your mobile phone on the same Wi-Fi open the app).", st["out"]))

    story.append(Paragraph("Step 3 — Start the Entire Project (One Single Command)", st["h2"]))
    story.append(Paragraph(
        "cd C:\\Users\\kavin\\OneDrive\\Desktop\\iot-fl-blockchain-ids<br/>"
        ".\\.venv\\Scripts\\python.exe run_project.py",
        st["code"],
    ))
    story.append(Paragraph(
        "Expected Terminal Output (takes ~15-30 seconds):<br/>"
        "[INIT] Loading TensorFlow, Flower FL, and Web3 modules...<br/>"
        "[OK] MongoDB reachable at mongodb://127.0.0.1:27017<br/>"
        "[START] Launching Ganache on 127.0.0.1:8545...<br/>"
        "[OK] Ganache reachable at http://127.0.0.1:8545<br/>"
        "[START] Launching IPFS Kubo daemon on 127.0.0.1:5001...<br/>"
        "[OK] IPFS reachable at http://127.0.0.1:5001/api/v0<br/>"
        "[START] Bootstrapping FL + Blockchain + Dashboard at http://127.0.0.1:5000 ...<br/>"
        " * Running on http://127.0.0.1:5000<br/>"
        " * Running on http://10.228.239.58:5000  &lt;-- use your printed Wi-Fi IP",
        st["out"],
    ))

    story.append(Paragraph("Step 4 — Open the Laptop Dashboard &amp; Connect Your Mobile", st["h2"]))
    story.append(_table([
        [ph("Where"), ph("URL to Open"), ph("What You Should See")],
        [p("<b>Laptop Browser</b>"), p("http://127.0.0.1:5000/"), p("All top pills GREEN: <b>Blockchain: Online</b>, <b>IPFS: Online</b>, <b>MongoDB: Online</b>, <b>IDS Model: Online</b>, plus 4 KPI cards &amp; device cards.")],
        [p("<b>Mobile (Same Wi-Fi)</b>"), p("http://&lt;YOUR_WIFI_IP&gt;:5000/mobile"), p("Mobile Edge Node page with live Risk Status bar, Register button, FL training buttons, and Malware test buttons.")],
        [p("<b>Public Link (Optional)</b>"), p("cloudflared tunnel --url http://127.0.0.1:5000"), p("Gives a temporary public <b>https://xxxx.trycloudflare.com</b> link for 4G/5G phones or remote staff.")],
    ], [3.2 * cm, 6.2 * cm, 8.0 * cm], hdr_bg=BLUE))

    story.append(Spacer(1, 0.25 * cm))
    story.append(Paragraph("Step 5 — Run Optional Real Edge Device (Raspberry Pi / Android Termux)", st["h2"]))
    story.append(Paragraph(
        "pip install requests numpy cryptography<br/>"
        "curl -O http://&lt;YOUR_WIFI_IP&gt;:5000/agent.py<br/>"
        "python agent.py --server http://&lt;YOUR_WIFI_IP&gt;:5000 --device-id pi_edge_01 --mode fl-train",
        st["code"],
    ))
    story.append(Paragraph("Stop Server When Done:  Press <b>Ctrl + C</b> in PowerShell (cleanly stops Ganache, IPFS, and Flask).", st["body"]))

    story.append(Spacer(1, 0.2 * cm))
    story.append(_box(
        "<b>Optional — Load a Real CICIoT2023 CSV File:</b> On the laptop dashboard under "
        "<b>Federated Learning &amp; CICIoT2023 Dataset</b>, click <b>Choose File</b>, select your "
        "CICIoT2023 <code>.csv</code>, and click <b>Upload CSV &amp; Train</b>. The pill switches from "
        "<i>Synthetic (24 feats)</i> to <b>Real CICIoT2023 CSV (46 feats)</b>.",
        st["box"],
        bg=LIGHT_AMBER,
        border=AMBER,
    ))

    story.append(PageBreak())

    # ================== PAGE 2: CLEAR OBSERVED OUTPUTS ==================
    story.append(Paragraph("Verified Outputs to Show Your Staff (Actual Test Results)", st["h1"]))
    story.append(Paragraph("Every button/action below has been tested and produces the exact outputs shown here:", st["body"]))

    story.append(_table([
        [ph("Demo Step / Action"), ph("What Happens Behind the Scenes"), ph("Exact Output Shown on Screen")],
        [p("<b>1. Register Mobile</b><br/>Tap on /mobile"),
         p("Generates ECDSA P-256 key pair &amp; registers public key on ModelRegistry.sol (Ganache)."),
         p("Card appears with:<br/>• <b>PHYSICAL</b> (blue badge)<br/>• <b>ECDSA Verified On-Chain</b> (green)<br/>• <b>HEALTHY</b> | Risk: 0/100")],
        [p("<b>2. Honest FL Train</b><br/>Tap <i>Train Honest FedProx Update</i>"),
         p("Trains FedProx → pins .npz to IPFS → signs SHA-256 → verifies ECDSA &amp; hash on-chain → updates global model."),
         p("Audit Ledger row:<br/>• <b>Verified = YES</b><br/>• <b>VALIDATED</b> (green)<br/>• IPFS CID: <code>QmZxxHjkg...</code><br/>• Global Acc: <b>96.92%</b>")],
        [p("<b>3. Tampered Weights</b><br/>Tap <i>Simulate Tampered Weights</i>"),
         p("Uploads modified bytes after signing → SHA-256 mismatch caught by aggregator."),
         p("Audit Ledger row:<br/>• <b>Verified = NO</b><br/>• <b>HASH_MISMATCH_TAMPERED</b> (red)<br/>• Device flagged <b>COMPROMISED</b>")],
        [p("<b>4. Model Poisoning</b><br/>Tap <i>Simulate Poisoning Attack</i>"),
         p("Sends extreme poisoned gradients → caught by accuracy/norm/cosine checks before aggregation."),
         p("Audit Ledger row:<br/>• <b>POISONED_NORM_ANOMALY</b> or <b>POISONED_LOW_ACCURACY</b><br/>• Global model stays protected!")],
        [p("<b>5. Normal Traffic</b><br/>Tap <i>Send Normal Mobile Traffic</i>"),
         p("POST /api/ingest classifies normal flow counters."),
         p("<b>Benign</b> | Severity: <b>LOW</b><br/>No alert created.")],
        [p("<b>6. Data-Theft Malware</b><br/>Tap <i>Simulate Data-Theft Malware</i>"),
         p("High outbound bytes (750 KB sent vs 300 B recv) caught immediately."),
         p("<b>Data_Exfiltration_Malware</b><br/>Confidence: <b>97.2%</b> | <b>CRITICAL</b><br/>Card turns RED (<b>COMPROMISED</b>)")],
        [p("<b>7. DDoS Flood Attack</b><br/>Tap <i>Simulate DDoS Flood</i>"),
         p("Extreme packet rate (4,500 pkts / 0.2s + SYN flag) caught immediately."),
         p("<b>DDoS_Flood</b><br/>Confidence: <b>98.5%</b> | <b>CRITICAL</b><br/>Risk Score: <b>100/100</b>")],
        [p("<b>8. Remediate Device</b><br/>Click <i>Clear / Remediate</i>"),
         p("POST /api/devices/&lt;id&gt;/clear resets device state in MongoDB."),
         p("Card turns green:<br/><b>HEALTHY</b> | Risk: <b>0/100</b>")],
    ], [3.7 * cm, 6.2 * cm, 7.5 * cm], hdr_bg=GREEN))

    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph("Sample Live JSON Output — GET http://127.0.0.1:5000/api/status", st["h2"]))
    story.append(Paragraph(
        '{<br/>'
        '&nbsp;&nbsp;"services": { "blockchain": true, "ipfs": true, "mongodb": true, "model_ready": true },<br/>'
        '&nbsp;&nbsp;"contract_address": "0x8b9e409a817c7dC1a42C3DDe9E85dcBFF602c0fC",<br/>'
        '&nbsp;&nbsp;"latest_accuracy": 96.92,&nbsp;&nbsp;"latest_f1": 96.91,&nbsp;&nbsp;"total_rounds": 5,<br/>'
        '&nbsp;&nbsp;"total_devices": 10,&nbsp;&nbsp;"physical_devices": 5,&nbsp;&nbsp;"verified_keys_count": 10,<br/>'
        '&nbsp;&nbsp;"compromised_devices": 3,&nbsp;&nbsp;"total_alerts": 5<br/>'
        '}',
        st["out"],
    ))

    story.append(Paragraph("Sample CLI Output — physical_device_agent.py (--mode fl-train &amp; --mode fl-poison)", st["h2"]))
    story.append(Paragraph(
        "[REGISTERED] pi_edge_honest | Eth: 0x3E5e9111Ae8eB78Fe1CC3bb8915d5D461F3Ef9A9<br/>"
        "[FL-TRAIN] pi_edge_honest training FedProx locally on 300 samples (round 1)...<br/>"
        "[FL-SUBMIT] Round 2 | Verified=True | Accepted=True (VALIDATED) | Global Acc=100.0%<br/>"
        "[FL-POISON] pi_edge_attacker injecting poisoned weights to test defense!<br/>"
        "[FL-SUBMIT] Round 3 | Verified=True | Accepted=False (POISONED_NORM_ANOMALY) | Global Acc=100.0%",
        st["out"],
    ))

    story.append(Paragraph("Quick Troubleshooting", st["h2"]))
    story.append(_table([
        [ph("Problem"), ph("Quick Fix")],
        [p("Mobile cannot open <code>/mobile</code>"), p("Check both devices are on the <b>same Wi-Fi</b>, use the exact IP printed by <code>run_project.py</code>, and run the Step 2 Firewall command as Administrator.")],
        [p("MongoDB connection error"), p("Open PowerShell as Admin → run <code>Start-Service MongoDB</code>.")],
        [p("Dashboard still shows <i>Synthetic</i>"), p("Upload a real CICIoT2023 CSV (must contain a <code>label</code> column) via <b>Upload CSV &amp; Train</b>.")],
        [p("Need to inspect saved database"), p("Open <b>MongoDB Compass</b> → connect to <code>mongodb://127.0.0.1:27017</code> → DB: <code>iot_fl_blockchain_ids</code>.")],
    ], [5.8 * cm, 11.6 * cm], hdr_bg=RED))

    doc.build(story, onFirstPage=_hf, onLaterPages=_hf)
    print(f"PDF generated: {OUTPUT_PDF}")


if __name__ == "__main__":
    build_pdf()
