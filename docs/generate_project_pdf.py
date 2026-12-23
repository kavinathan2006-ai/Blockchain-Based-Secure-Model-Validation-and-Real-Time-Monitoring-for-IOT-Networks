"""
Generates a clean, beginner-friendly, staff-ready PDF guide:
  docs/Project_Workflow_and_Viva_Guide.pdf

Includes:
  - Visual vector workflow / architecture diagrams
  - Exact tools, libraries, and model versions used in this project
  - Hybrid storage explanation (on-device, IPFS, Ganache/Ethereum, MongoDB)
  - Step-by-step execution & live mobile/laptop demo guide
  - 26 Viva Questions & Answers grouped by topic
"""
import os

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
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

# Color Palette
NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#1e293b")
BLUE = colors.HexColor("#2563eb")
LIGHT_BLUE = colors.HexColor("#eff6ff")
TEAL = colors.HexColor("#0d9488")
LIGHT_TEAL = colors.HexColor("#f0fdfa")
GREEN = colors.HexColor("#059669")
LIGHT_GREEN = colors.HexColor("#ecfdf5")
AMBER = colors.HexColor("#d97706")
LIGHT_AMBER = colors.HexColor("#fffbeb")
RED = colors.HexColor("#dc2626")
LIGHT_RED = colors.HexColor("#fef2f2")
PURPLE = colors.HexColor("#7c3aed")
LIGHT_PURPLE = colors.HexColor("#f5f3ff")
GRAY_TEXT = colors.HexColor("#475569")
BORDER = colors.HexColor("#cbd5e1")
ROW_ALT = colors.HexColor("#f8fafc")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_PDF = os.path.join(BASE_DIR, "docs", "Project_Workflow_and_Viva_Guide.pdf")


def _draw_box(d, x, y, w, h, title, sub, fill, stroke, title_color=NAVY):
    d.add(Rect(x, y, w, h, rx=5, ry=5, fillColor=fill, strokeColor=stroke, strokeWidth=1.2))
    d.add(String(x + w / 2, y + h - 14, title, fontName="Helvetica-Bold", fontSize=7.4, fillColor=title_color, textAnchor="middle"))
    lines = sub.split("\n")
    start_y = y + h - 25
    for idx, line in enumerate(lines):
        d.add(String(x + w / 2, start_y - idx * 8.5, line, fontName="Helvetica", fontSize=6.2, fillColor=GRAY_TEXT, textAnchor="middle"))


def _draw_arrow_h(d, x1, y, x2, color=SLATE):
    d.add(Line(x1, y, x2, y, strokeColor=color, strokeWidth=1.2))
    if x2 > x1:
        d.add(Polygon([x2, y, x2 - 4.5, y + 2.6, x2 - 4.5, y - 2.6], fillColor=color, strokeColor=color))
    else:
        d.add(Polygon([x2, y, x2 + 4.5, y + 2.6, x2 + 4.5, y - 2.6], fillColor=color, strokeColor=color))


def _draw_arrow_v(d, x, y1, y2, color=SLATE):
    d.add(Line(x, y1, x, y2, strokeColor=color, strokeWidth=1.2))
    if y2 < y1:
        d.add(Polygon([x, y2, x - 2.6, y2 + 4.5, x + 2.6, y2 + 4.5], fillColor=color, strokeColor=color))
    else:
        d.add(Polygon([x, y2, x - 2.6, y2 - 4.5, x + 2.6, y2 - 4.5], fillColor=color, strokeColor=color))


def build_architecture_diagram() -> Drawing:
    """Create crisp vector workflow diagram matching Steps 0-11 of the project."""
    w, h = 490, 290
    d = Drawing(w, h)
    # Background frame
    d.add(Rect(0, 0, w, h, rx=8, ry=8, fillColor=colors.HexColor("#f8fafc"), strokeColor=BORDER, strokeWidth=1))

    # Row labels
    d.add(String(12, 274, "END-TO-END SYSTEM ARCHITECTURE & WORKFLOW (STEPS 0 - 11)", fontName="Helvetica-Bold", fontSize=8.5, fillColor=NAVY))

    # ROW 1: Steps 0 -> 1 -> 2 -> 3
    y1, bh = 212, 48
    bw = 104
    xs = [12, 132, 252, 372]
    _draw_box(d, xs[0], y1, bw, bh, "0. Device Registration", "ECDSA P-256 Key Pair\nPublic Key -> Blockchain\n(One-Time Setup)", LIGHT_PURPLE, PURPLE)
    _draw_box(d, xs[1], y1, bw, bh, "1. IoT Devices", "Smart Cam, Lock, Phone\nLocal Traffic / CICIoT2023\n(Private Data Stays Local)", LIGHT_BLUE, BLUE)
    _draw_box(d, xs[2], y1, bw, bh, "2. Local FL Training", "FedProx Algorithm\nTF / Pure-NumPy MLP\nLoss + (mu/2)||w - wt||^2", LIGHT_BLUE, BLUE)
    _draw_box(d, xs[3], y1, bw, bh, "3. Model Weights", "Trained Local Weights\nSerialized as .npz\n(Ready for IPFS)", LIGHT_BLUE, BLUE)
    _draw_arrow_h(d, xs[0] + bw, y1 + bh / 2, xs[1])
    _draw_arrow_h(d, xs[1] + bw, y1 + bh / 2, xs[2])
    _draw_arrow_h(d, xs[2] + bw, y1 + bh / 2, xs[3])

    # Connector Row 1 -> Row 2
    _draw_arrow_v(d, xs[3] + bw / 2, y1, 180)

    # ROW 2: Steps 4 -> 5 -> 6 -> 7 (right-to-left or left-to-right; draw clean right-to-left labeled)
    y2 = 132
    _draw_box(d, xs[3], y2, bw, bh, "4. IPFS Storage", "Off-Chain Pinning\nKubo v0.43.2 (:5001)\nReturns Unique CID", LIGHT_TEAL, TEAL)
    _draw_box(d, xs[2], y2, bw, bh, "5. SHA-256 Hash", "Digital Fingerprint\nof Model Weight Bytes\n(Tamper Detection)", LIGHT_TEAL, TEAL)
    _draw_box(d, xs[1], y2, bw, bh, "6. Digital Signature", "Hash Signed With\nDevice Private Key\n(ECDSA P-256)", LIGHT_AMBER, AMBER)
    _draw_box(d, xs[0], y2, bw, bh, "7. Submit On-Chain", "ModelRegistry.sol\nCID + Hash + Signature\n(Ethereum / Ganache)", LIGHT_PURPLE, PURPLE)
    _draw_arrow_h(d, xs[3], y2 + bh / 2, xs[2] + bw)
    _draw_arrow_h(d, xs[2], y2 + bh / 2, xs[1] + bw)
    _draw_arrow_h(d, xs[1], y2 + bh / 2, xs[0] + bw)

    # Connector Row 2 -> Row 3
    _draw_arrow_v(d, xs[0] + bw / 2, y2, 100)

    # ROW 3: Steps 8 -> 9 -> 10 -> 11
    y3 = 52
    _draw_box(d, xs[0], y3, bw, bh, "8. Verify (BC + IPFS)", "Check Registered Key\nVerify ECDSA Signature\nMatch SHA-256 Hash", LIGHT_PURPLE, PURPLE)
    _draw_box(d, xs[1], y3, bw, bh, "9. Poisoning Defense", "Val Acc + Cosine Sim\nNorm Ratio + Post-Merge\nReject Malicious Updates", LIGHT_RED, RED)
    _draw_box(d, xs[2], y3, bw, bh, "10. Global Update", "Aggregate Valid Models\nSave global_model.keras\nRecord Round on Ganache", LIGHT_GREEN, GREEN)
    _draw_box(d, xs[3], y3, bw, bh, "11. Live IDS Monitor", "Flask API + MongoDB\nChart.js Dashboard\nFlag COMPROMISED Node", LIGHT_GREEN, GREEN)
    _draw_arrow_h(d, xs[0] + bw, y3 + bh / 2, xs[1])
    _draw_arrow_h(d, xs[1] + bw, y3 + bh / 2, xs[2])
    _draw_arrow_h(d, xs[2] + bw, y3 + bh / 2, xs[3])

    # Bottom Legend strip
    d.add(Rect(12, 14, 464, 24, rx=4, ry=4, fillColor=colors.white, strokeColor=BORDER, strokeWidth=0.6))
    legend_items = [
        (22, LIGHT_BLUE, BLUE, "Edge / FL Training"),
        (120, LIGHT_TEAL, TEAL, "IPFS Off-Chain"),
        (210, LIGHT_PURPLE, PURPLE, "Blockchain (Ganache)"),
        (320, LIGHT_RED, RED, "Attack Defense"),
        (400, LIGHT_GREEN, GREEN, "Global & Monitor"),
    ]
    for lx, lfill, lstroke, ltext in legend_items:
        d.add(Rect(lx, 21, 10, 10, fillColor=lfill, strokeColor=lstroke, strokeWidth=0.9))
        d.add(String(lx + 14, 23.5, ltext, fontName="Helvetica", fontSize=6.4, fillColor=NAVY))

    return d


def build_realtime_detection_diagram() -> Drawing:
    """Mini diagram showing real-time smart device malware/attack detection loop."""
    w, h = 490, 96
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, rx=8, ry=8, fillColor=colors.HexColor("#f8fafc"), strokeColor=BORDER, strokeWidth=1))
    d.add(String(12, 80, "REAL-TIME PHYSICAL DEVICE THREAT DETECTION FLOW (/api/ingest)", fontName="Helvetica-Bold", fontSize=8, fillColor=NAVY))

    bw, bh, y = 104, 50, 16
    xs = [12, 132, 252, 372]
    _draw_box(d, xs[0], y, bw, bh, "Physical Device", "Mobile / Raspberry Pi\nESP32 / Agent Script\nSends Flow JSON", LIGHT_BLUE, BLUE)
    _draw_box(d, xs[1], y, bw, bh, "Flask API (:5000)", "POST /api/ingest\nAuto-Registers Device\nTracks IP & Device ID", LIGHT_TEAL, TEAL)
    _draw_box(d, xs[2], y, bw, bh, "Hybrid IDS Engine", "CICIoT2023 -> Keras MLP\nRaw Bytes -> Behavior\n5 Threat Categories", LIGHT_AMBER, AMBER)
    _draw_box(d, xs[3], y, bw, bh, "MongoDB & Alert UI", "Risk Score (0-100)\nCOMPROMISED Badge\nLive Chart.js Alerts", LIGHT_RED, RED)
    _draw_arrow_h(d, xs[0] + bw, y + bh / 2, xs[1])
    _draw_arrow_h(d, xs[1] + bw, y + bh / 2, xs[2])
    _draw_arrow_h(d, xs[2] + bw, y + bh / 2, xs[3])
    return d


def _header_footer(canvas, doc):
    canvas.saveState()
    page_num = canvas.getPageNumber()
    if page_num > 1:
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, A4[1] - 14 * mm, A4[0] - 18 * mm, A4[1] - 14 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GRAY_TEXT)
        canvas.drawString(18 * mm, A4[1] - 11.5 * mm, "Blockchain-Based Secure Model Validation & Real-Time Monitoring for IoT Networks")
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 11.5 * mm, "Project Workflow & Viva Guide")
    # Footer
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(GRAY_TEXT)
    canvas.drawString(18 * mm, 9 * mm, "Final Year Project Complete Reference  |  Beginner-Friendly & Staff Viva Edition")
    canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {page_num}")
    canvas.restoreState()


def _styled_table(data, col_widths, header_bg=NAVY):
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), header_bg),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8.2),
                ("TOPPADDING", (0, 0), (-1, 0), 5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5),
                ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 1), (-1, -1), 7.6),
                ("TEXTCOLOR", (0, 1), (-1, -1), NAVY),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 1), (-1, -1), 3.6),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 3.6),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
            ]
        )
    )
    return tbl


def _callout(text, styles, bg=LIGHT_BLUE, border=BLUE):
    t = Table([[Paragraph(text, styles["callout"])]], colWidths=[17.4 * cm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 0.8, border),
                ("LINEBEFORE", (0, 0), (0, -1), 3.2, border),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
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
        topMargin=19 * mm,
        bottomMargin=18 * mm,
        title="Blockchain-Based Secure Model Validation and Real-Time Monitoring for IoT Networks",
    )

    base = getSampleStyleSheet()
    styles = {
        "cover_tag": ParagraphStyle("cover_tag", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=9.5, textColor=BLUE, spaceAfter=8),
        "cover_title": ParagraphStyle("cover_title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=23, leading=28, textColor=NAVY, alignment=TA_LEFT, spaceAfter=10),
        "cover_sub": ParagraphStyle("cover_sub", parent=base["Normal"], fontName="Helvetica", fontSize=11.5, leading=16, textColor=GRAY_TEXT, spaceAfter=18),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=14, textColor=NAVY, spaceBefore=10, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, textColor=BLUE, spaceBefore=9, spaceAfter=4),
        "body": ParagraphStyle("body", parent=base["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=SLATE, spaceAfter=5),
        "bullet": ParagraphStyle("bullet", parent=base["Normal"], fontName="Helvetica", fontSize=8.7, leading=12.5, textColor=SLATE, leftIndent=12, spaceAfter=3),
        "callout": ParagraphStyle("callout", parent=base["Normal"], fontName="Helvetica", fontSize=8.6, leading=12.5, textColor=NAVY),
        "code": ParagraphStyle("code", parent=base["Normal"], fontName="Courier", fontSize=7.8, leading=11, textColor=colors.HexColor("#0f172a"), backColor=colors.HexColor("#f1f5f9"), borderPadding=5, spaceAfter=5),
        "q": ParagraphStyle("q", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8.8, leading=12, textColor=NAVY, spaceBefore=5, spaceAfter=1.5),
        "a": ParagraphStyle("a", parent=base["Normal"], fontName="Helvetica", fontSize=8.4, leading=11.8, textColor=GRAY_TEXT, leftIndent=10, spaceAfter=4),
        "cell": ParagraphStyle("cell", parent=base["Normal"], fontName="Helvetica", fontSize=7.4, leading=9.8, textColor=NAVY),
        "cell_hdr": ParagraphStyle("cell_hdr", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=7.7, leading=10, textColor=colors.white),
    }

    def p(txt):
        return Paragraph(txt, styles["cell"])

    def ph(txt):
        return Paragraph(txt, styles["cell_hdr"])

    story = []

    # ===================== COVER PAGE =====================
    story.append(Spacer(1, 1.5 * cm))
    story.append(Paragraph("FINAL YEAR PROJECT  •  COMPLETE WORKFLOW &amp; VIVA GUIDE", styles["cover_tag"]))
    story.append(Paragraph("Blockchain-Based Secure Model Validation and Real-Time Monitoring for IoT Networks", styles["cover_title"]))
    story.append(Paragraph(
        "A complete, beginner-friendly technical handbook covering the system workflow diagram, "
        "exact tools &amp; model versions, hybrid data storage architecture, step-by-step execution "
        "with laptop &amp; mobile devices, and viva questions with ready answers.",
        styles["cover_sub"],
    ))
    story.append(HRFlowable(width="100%", thickness=2, color=BLUE, spaceAfter=14))

    meta_rows = [
        [ph("Field"), ph("Details")],
        [p("<b>Domain</b>"), p("Cyber Security &amp; Internet of Things (IoT)")],
        [p("<b>Core Technologies</b>"), p("Federated Learning (FedProx), Ethereum (Ganache), Solidity, IPFS, ECDSA, SHA-256, Flask, MongoDB, Chart.js")],
        [p("<b>Dataset Support</b>"), p("Real CICIoT2023 CSV (46 features, 34 attack labels) + Built-in Synthetic Fallback (24 features, 6,000 samples)")],
        [p("<b>GitHub Repository</b>"), p("https://github.com/kavinathan2006-ai/Blockchain-Based-Secure-Model-Validation-and-Real-Time-Monitoring-for-IOT-Networks")],
        [p("<b>Local Dashboard URL</b>"), p("http://127.0.0.1:5000/  |  Mobile Node: http://&lt;LAPTOP_WIFI_IP&gt;:5000/mobile")],
    ]
    story.append(_styled_table(meta_rows, [4.6 * cm, 12.8 * cm], header_bg=BLUE))
    story.append(Spacer(1, 1.0 * cm))

    story.append(_callout(
        "<b>One-Line Viva Summary (Memorize This!):</b><br/>"
        "<i>\"My project uses <b>Federated Learning (FedProx)</b> so IoT devices keep user data private, "
        "<b>Blockchain + IPFS + Digital Signatures</b> to block tampered or poisoned model updates, "
        "and a <b>real-time dashboard</b> that immediately identifies which exact smart device is infected "
        "by malware, data-theft code, or cyberattacks.\"</i>",
        styles,
        bg=LIGHT_BLUE,
        border=BLUE,
    ))
    story.append(Spacer(1, 1.0 * cm))

    story.append(Paragraph("What Is Inside This Guide", styles["h2"]))
    toc_rows = [
        [ph("Section"), ph("Topic"), ph("Why It Helps in Viva")],
        [p("1"), p("Project Overview (Simple Analogy)"), p("Explain the whole project in 30 seconds to staff")],
        [p("2"), p("Workflow &amp; Architecture Diagrams"), p("Visual Step 0-11 pipeline + Live Threat Detection diagram")],
        [p("3"), p("Tools, Libraries &amp; Exact Versions"), p("Answer any question about what software/versions you used")],
        [p("4"), p("AI Model Architecture &amp; FedProx"), p("Explain the neural network, loss function, and 5 attack classes")],
        [p("5"), p("Hybrid Data Storage Architecture"), p("Answer 'Where is device data stored? Is it real?'")],
        [p("6"), p("Modules &amp; Source Code Map"), p("Show staff the exact file behind every feature")],
        [p("7"), p("How to Run &amp; Live Demo Sequence"), p("Step-by-step laptop + mobile phone Wi-Fi demo")],
        [p("8"), p("26 Viva Questions &amp; Answers"), p("Ready-made simple answers to common faculty questions")],
    ]
    story.append(_styled_table(toc_rows, [1.5 * cm, 6.9 * cm, 9.0 * cm], header_bg=SLATE))
    story.append(PageBreak())

    # ===================== SECTION 1: OVERVIEW =====================
    story.append(Paragraph("1. Project Overview (Simple &amp; Clear)", styles["h1"]))
    story.append(Paragraph(
        "Modern smart homes, hospitals, and industries use millions of <b>IoT (Internet of Things) devices</b> "
        "such as smart cameras, smart door locks, thermostats, and health sensors. Because these devices have limited "
        "security, attackers infect them with <b>data-theft malware, botnets, DDoS floods, and port scanners</b>.",
        styles["body"],
    ))
    story.append(Paragraph("<b>Why Traditional Systems Fail:</b>", styles["h2"]))
    story.append(Paragraph("• <b>Centralized IDS (Old Way):</b> All raw user data is sent to one central server — this causes privacy leaks, high network bandwidth, and a single point of failure.", styles["bullet"]))
    story.append(Paragraph("• <b>Normal Federated Learning (FL):</b> Protects privacy by training on each device locally, <b>but</b> a central server blindly trusts incoming model updates — hackers can send <b>poisoned models</b>, fake a device, or tamper with weights in transit.", styles["bullet"]))

    story.append(Paragraph("<b>How Our Project Solves This:</b>", styles["h2"]))
    story.append(Paragraph(
        "Think of our project as a <b>smart security guard team</b> for IoT devices. Every device learns to spot attacks "
        "on its own data (raw data never leaves the device). When it shares its learning (model weights), the file is "
        "locked in <b>IPFS</b>, stamped with a <b>SHA-256 fingerprint</b>, and signed with a <b>secret ECDSA private key</b>. "
        "Our <b>Ethereum smart contract</b> verifies identity and integrity, our <b>validator</b> blocks poisoned models, "
        "and our <b>live dashboard</b> immediately turns any infected physical or simulated device <b>RED (COMPROMISED)</b>.",
        styles["body"],
    ))

    # ===================== SECTION 2: WORKFLOW DIAGRAMS =====================
    story.append(Paragraph("2. Complete Project Workflow Diagrams", styles["h1"]))
    story.append(Paragraph(
        "The diagram below shows all 12 steps (Steps 0 to 11) from one-time device registration to real-time malware "
        "detection and dashboard alerting:",
        styles["body"],
    ))
    arch_d = build_architecture_diagram()
    arch_d.scale(0.95, 0.88)
    arch_d.width *= 0.95
    arch_d.height *= 0.88
    story.append(arch_d)
    story.append(Spacer(1, 0.25 * cm))
    rt_d = build_realtime_detection_diagram()
    rt_d.scale(0.95, 0.90)
    rt_d.width *= 0.95
    rt_d.height *= 0.90
    story.append(rt_d)
    story.append(Spacer(1, 0.25 * cm))
    story.append(_callout(
        "<b>Key Concept for Staff:</b> Notice there are <b>two loops working together</b>: "
        "(1) The <b>FL + Blockchain Security Loop</b> keeps the AI model accurate and safe from poisoned updates, "
        "and (2) The <b>Real-Time Monitoring Loop</b> checks every incoming packet from physical/mobile devices "
        "to immediately find which exact device is compromised.",
        styles,
        bg=LIGHT_GREEN,
        border=GREEN,
    ))
    story.append(PageBreak())

    # ===================== SECTION 3: TOOLS & VERSIONS =====================
    story.append(Paragraph("3. Exact Tools, Libraries &amp; Versions Used", styles["h1"]))
    story.append(Paragraph(
        "All versions below are verified directly from your installed project environment (<code>.venv</code> and local tools):",
        styles["body"],
    ))

    tools_data = [
        [ph("Category"), ph("Tool / Library"), ph("Exact Version"), ph("Why We Used It (Simple Explanation)")],
        [p("Language"), p("Python"), p("3.14.6"), p("Main language for AI/ML, FL, cryptography, Web3, and backend API.")],
        [p("Deep Learning"), p("TensorFlow / Keras"), p("2.22.0 / 3.16.0"), p("Builds &amp; trains the neural network intrusion detection model.")],
        [p("Federated Learning"), p("Flower (flwr)"), p("1.46.0"), p("Framework for FL client abstraction (IoTFedProxClient NumPyClient).")],
        [p("ML Utilities"), p("scikit-learn"), p("1.10.0"), p("Feature scaling (StandardScaler), train/test split, Accuracy &amp; F1 metrics.")],
        [p("Data Processing"), p("pandas / numpy"), p("3.1.2 / 2.5.5"), p("Loads CICIoT2023 CSV files, handles arrays, and runs NumPy edge training.")],
        [p("Blockchain Node"), p("Ganache CLI"), p("v7.9.2"), p("Local Ethereum blockchain (Chain ID 1337, port 8545) with zero gas cost.")],
        [p("Smart Contract"), p("Solidity / py-solc-x"), p("0.8.20 / 2.1.0"), p("Writes &amp; compiles ModelRegistry.sol for device registry &amp; audit trail.")],
        [p("Blockchain Client"), p("Web3.py"), p("8.0.0"), p("Connects Python backend to the Ethereum smart contract on Ganache.")],
        [p("Decentralized Storage"), p("IPFS (Kubo CLI)"), p("v0.43.2"), p("Stores trained .npz model weights off-chain and returns unique CID.")],
        [p("Cryptography"), p("cryptography + hashlib"), p("50.0.2 + stdlib"), p("ECDSA P-256 public/private key signatures + SHA-256 file hashing.")],
        [p("Backend API"), p("Flask / Flask-CORS"), p("3.1.3 / 6.0.5"), p("Serves REST APIs, real-time /api/ingest endpoint, and web pages.")],
        [p("Database"), p("MongoDB / PyMongo"), p("8.3 / 4.20.3"), p("Stores device status, risk scores, FL rounds, and intrusion alerts.")],
        [p("Frontend &amp; Charts"), p("HTML / CSS / JS / Chart.js"), p("Chart.js 4.4.3"), p("Live auto-refreshing monitoring dashboard &amp; /mobile edge page.")],
        [p("Wallet &amp; Dev Tools"), p("MetaMask / Node / Git"), p("Node 22.23 / Git 2.55"), p("Optional wallet link, running Ganache CLI, and GitHub version control.")],
    ]
    story.append(_styled_table(tools_data, [3.0 * cm, 3.8 * cm, 2.8 * cm, 7.8 * cm]))
    story.append(Spacer(1, 0.4 * cm))

    # ===================== SECTION 4: AI MODEL DETAILS =====================
    story.append(Paragraph("4. AI / ML Model Architecture &amp; FedProx Algorithm", styles["h1"]))
    story.append(Paragraph(
        "Our intrusion detection model is a <b>Multi-Layer Perceptron (MLP) Neural Network</b> built in TensorFlow/Keras "
        "(and mirrored identically in pure NumPy inside <code>physical_device_agent.py</code> so lightweight devices like "
        "a Raspberry Pi can train locally <b>without</b> installing TensorFlow!).",
        styles["body"],
    ))
    arch_data = [
        [ph("Layer"), ph("Type / Shape"), ph("Activation"), ph("Purpose")],
        [p("Input"), p("24 (synthetic) or 46 (CICIoT2023)"), p("—"), p("Network flow features scaled with StandardScaler.")],
        [p("Hidden 1"), p("Dense (128 neurons)"), p("ReLU"), p("Learns high-level traffic patterns.")],
        [p("Regularize"), p("Dropout (20%)"), p("—"), p("Prevents overfitting on small device datasets.")],
        [p("Hidden 2"), p("Dense (64 neurons)"), p("ReLU"), p("Refines attack vs. benign feature combinations.")],
        [p("Regularize"), p("Dropout (20%)"), p("—"), p("Improves generalization across Non-IID devices.")],
        [p("Hidden 3"), p("Dense (32 neurons)"), p("ReLU"), p("Compresses learned representation.")],
        [p("Output"), p("Dense (5 classes)"), p("Softmax"), p("Outputs probability for each of the 5 threat classes.")],
    ]
    story.append(_styled_table(arch_data, [2.4 * cm, 4.9 * cm, 2.4 * cm, 7.7 * cm], header_bg=TEAL))
    story.append(Spacer(1, 0.25 * cm))

    story.append(Paragraph(
        "<b>Training Settings (config.py):</b> Optimizer = <b>Adam</b> (learning rate = <b>0.003</b>), "
        "Local Epochs = <b>4</b>, Batch Size = <b>64</b>, Proximal Constant <b>μ (FEDPROX_MU) = 0.01</b>, "
        "Non-IID Partition = <b>Dirichlet (α = 0.5)</b>.",
        styles["body"],
    ))
    story.append(Paragraph(
        "<b>FedProx Loss Formula:</b> &nbsp; <code>L_fedprox(w) = CrossEntropy(w) + (μ / 2) × ||w − w_global||²</code><br/>"
        "<i>Simple meaning:</i> Normal FL can drift apart when every device has different data (Non-IID). "
        "The extra FedProx term gently pulls each device's local model close to the global model so training stays stable and accurate.",
        styles["body"],
    ))

    story.append(Paragraph("<b>The 5 Detected Threat Classes:</b>", styles["h2"]))
    cls_data = [
        [ph("ID"), ph("Threat Class Name"), ph("Severity"), ph("Examples / Mapped CICIoT2023 Attacks")],
        [p("0"), p("Benign"), p("LOW"), p("Normal IoT device traffic (BenignTraffic).")],
        [p("1"), p("Data_Exfiltration_Malware"), p("CRITICAL"), p("Backdoor_Malware, CommandInjection, XSS, SQLi, Spoofing, Data Theft.")],
        [p("2"), p("Botnet_Malware"), p("HIGH"), p("Mirai botnet floods, DictionaryBruteForce, C2 beaconing.")],
        [p("3"), p("DDoS_Flood"), p("CRITICAL"), p("DDoS-* and DoS-* high-rate SYN/UDP/HTTP floods.")],
        [p("4"), p("Recon_PortScan"), p("MEDIUM"), p("Recon-* scans and VulnerabilityScan probing.")],
    ]
    story.append(_styled_table(cls_data, [1.0 * cm, 4.9 * cm, 2.2 * cm, 9.3 * cm], header_bg=RED))
    story.append(PageBreak())

    # ===================== SECTION 5: DATA STORAGE =====================
    story.append(Paragraph("5. Hybrid Data Storage Architecture ('Where Is Data Stored?')", styles["h1"]))
    story.append(Paragraph(
        "Faculty very commonly ask where device data is stored and why we don't put everything on the blockchain. "
        "Our project uses a <b>4-layer hybrid storage design</b> for privacy, low cost, speed, and tamper-proofing:",
        styles["body"],
    ))
    storage_data = [
        [ph("Data Type"), ph("Where Stored"), ph("Real?"), ph("Why This Storage?")],
        [p("Raw IoT User / Traffic Data"), p("Stays ON the IoT device only"), p("Real FL Design"), p("Protects user privacy — never uploaded to a central server.")],
        [p("Trained Model Weights (.npz)"), p("IPFS (Kubo v0.43.2)<br/>%LOCALAPPDATA%\\iot_fl_ipfs_repo"), p("YES — Real IPFS"), p("Off-chain decentralized storage; avoids expensive blockchain gas fees; returns unique CID (Qm...).")],
        [p("Public Keys, SHA-256 Hash, ECDSA Signature, CID, Validation Status"), p("Ethereum Smart Contract<br/>(ModelRegistry.sol on Ganache)<br/>%LOCALAPPDATA%\\iot_fl_ganache_db"), p("Real EVM Contract (Local Testnet)"), p("Immutable, tamper-proof audit trail. Same Solidity code deploys directly to Sepolia/Mainnet.")],
        [p("Device Status, Risk Scores, FL Rounds, Alerts, Traffic Logs"), p("MongoDB Server 8.3<br/>DB: iot_fl_blockchain_ids<br/>(port 27017)"), p("YES — Real MongoDB"), p("Fast live queries for dashboard charts &amp; alerts. Viewable directly in MongoDB Compass!")],
        [p("ECDSA Private Keys"), p("Local device only<br/>data/device_keys/ or .device_keys/"), p("YES — Real P-256"), p("Secret signing key — NEVER stored on blockchain or pushed to GitHub (.gitignore protected).")],
        [p("Active Global AI Model"), p("data/models/global_model.keras<br/>data/models/preprocessor.pkl"), p("YES — Real Keras"), p("Instant real-time inference &amp; hot-reload after each validated FL round.")],
    ]
    story.append(_styled_table(storage_data, [3.6 * cm, 5.2 * cm, 2.7 * cm, 5.9 * cm], header_bg=PURPLE))
    story.append(Spacer(1, 0.35 * cm))
    story.append(_callout(
        "<b>MongoDB Collections You Can Show in MongoDB Compass During Viva:</b><br/>"
        "Connect to <code>mongodb://127.0.0.1:27017</code> → Database: <b><code>iot_fl_blockchain_ids</code></b> → "
        "Collections: <code>devices</code> (status, risk score, Eth address), <code>fl_rounds</code> (accuracy, F1, CIDs), "
        "<code>model_updates</code> (audit decisions), <code>intrusion_alerts</code> (malware alerts), <code>traffic_logs</code> (live stream).",
        styles,
        bg=LIGHT_PURPLE,
        border=PURPLE,
    ))

    # ===================== SECTION 6: MODULES & FILE MAP =====================
    story.append(Paragraph("6. Project Modules &amp; Source Code Map", styles["h1"]))
    story.append(Paragraph(
        "If staff ask you to open the code behind any feature, use this exact file map:",
        styles["body"],
    ))
    files_data = [
        [ph("Module / Step"), ph("File Path"), ph("What This File Does")],
        [p("Launcher"), p("run_project.py"), p("Starts Ganache (:8545), IPFS (:5001), verifies MongoDB (:27017), runs Flask (:5000).")],
        [p("Config"), p("config.py"), p("Central settings: URLs, FL hyperparameters, poisoning thresholds, LAN host 0.0.0.0.")],
        [p("Module 1 (Step 0)"), p("contracts/ModelRegistry.sol"), p("Solidity smart contract: registerDevice, submitModelUpdate, recordValidationResult, recordGlobalModel.")],
        [p("Module 1 (Crypto)"), p("blockchain/crypto_utils.py"), p("Generates ECDSA P-256 keys, computes SHA-256 hash, signs &amp; verifies signatures.")],
        [p("Module 1 (Web3)"), p("blockchain/contract_manager.py"), p("Compiles Solidity with solc 0.8.20, deploys &amp; calls smart contract via Web3.py.")],
        [p("Module 2 (Data)"), p("fl_engine/dataset.py"), p("Loads real CICIoT2023 CSV (46 cols) or synthetic fallback; creates Non-IID Dirichlet splits.")],
        [p("Module 2 (AI/FL)"), p("fl_engine/model.py &amp; fedprox_client.py"), p("Builds Keras MLP model, trains with FedProx proximal loss inside Flower NumPyClient.")],
        [p("Module 3 (IPFS)"), p("ipfs_client/ipfs_store.py"), p("Uploads/pins model weights to IPFS Kubo HTTP API and retrieves bytes by CID.")],
        [p("Module 3 (Submit)"), p("fl_engine/secure_submitter.py"), p("Pins weights to IPFS, computes SHA-256, signs with private key, submits on-chain.")],
        [p("Modules 4 &amp; 5"), p("fl_engine/aggregator.py"), p("Verifies identity/signature/hash + runs poisoning checks + safe global aggregation.")],
        [p("Coordinator"), p("fl_engine/orchestrator.py"), p("Manages FL rounds, physical device registration, and external device submissions.")],
        [p("Module 6 (IDS)"), p("backend/detector.py"), p("Hybrid real-time detector (Keras MLP for CICIoT2023 + behavior check for raw counters).")],
        [p("Module 6 (DB/API)"), p("backend/db.py &amp; backend/app.py"), p("MongoDB persistence + REST APIs (/api/status, /api/ingest, /api/fl/*, /mobile).")],
        [p("Dashboard UI"), p("frontend/index.html, app.js, style.css"), p("Real-time Chart.js monitoring dashboard with device cards, alerts &amp; audit ledger.")],
        [p("Mobile &amp; Edge"), p("frontend/mobile.html &amp; physical_device_agent.py"), p("Zero-install mobile Wi-Fi node (/mobile) + standalone Python/NumPy edge agent.")],
    ]
    story.append(_styled_table(files_data, [3.0 * cm, 5.4 * cm, 9.0 * cm], header_bg=NAVY))
    story.append(PageBreak())

    # ===================== SECTION 7: HOW TO RUN & DEMO =====================
    story.append(Paragraph("7. Step-by-Step How to Run &amp; Viva Demo Script", styles["h1"]))
    story.append(Paragraph("<b>Step 1 — Verify MongoDB Service (One-Time Check):</b>", styles["h2"]))
    story.append(Paragraph("Get-Service MongoDB   # Should show Running (if Stopped: Start-Service MongoDB)", styles["code"]))

    story.append(Paragraph("<b>Step 2 — Allow Port 5000 in Windows Firewall (One-Time for Mobile Wi-Fi):</b>", styles["h2"]))
    story.append(Paragraph('New-NetFirewallRule -DisplayName "IoT-FL-Dashboard-5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow', styles["code"]))

    story.append(Paragraph("<b>Step 3 — Start the Entire Project (One Single Command!):</b>", styles["h2"]))
    story.append(Paragraph("cd C:\\Users\\kavin\\OneDrive\\Desktop\\iot-fl-blockchain-ids<br/>.\\.venv\\Scripts\\python.exe run_project.py", styles["code"]))
    story.append(Paragraph("Wait 15–30 seconds until all four services confirm online: <b>MongoDB</b>, <b>Ganache</b>, <b>IPFS</b>, and <b>Flask</b> (running on <code>http://127.0.0.1:5000</code> and your Wi-Fi IP e.g. <code>http://10.228.239.58:5000</code>).", styles["body"]))

    story.append(Paragraph("<b>Step 4 — Recommended 5-Minute Live Demo Sequence for Staff:</b>", styles["h2"]))
    demo_data = [
        [ph("#"), ph("Action (What You Click / Tap)"), ph("What Staff Will See on Screen")],
        [p("1"), p("Open <b>http://127.0.0.1:5000/</b> on laptop."), p("All status pills green (Blockchain, IPFS, MongoDB, IDS Model), accuracy ~96-100%, 5 base devices.")],
        [p("2"), p("On mobile (same Wi-Fi), open <b>/mobile</b> → tap <b>Register Mobile on Blockchain</b>."), p("Phone appears on laptop dashboard with blue <b>PHYSICAL</b> badge &amp; green <b>ECDSA Verified On-Chain</b>.")],
        [p("3"), p("On mobile, tap <b>Train Honest FedProx Update (IPFS + BC)</b>."), p("Audit ledger adds a new row: <b>Verified=YES</b>, <b>VALIDATED</b>, IPFS CID (Qm...), accuracy preserved.")],
        [p("4"), p("On mobile, tap <b>Simulate Tampered Weights</b> or <b>Poisoning Attack</b>."), p("Server rejects fake/poisoned update (<b>HASH_MISMATCH_TAMPERED</b> or <b>POISONED_*</b>). Phone turns <b>RED</b>!")],
        [p("5"), p("On mobile, tap <b>Simulate Data-Theft Malware</b> or <b>DDoS Flood</b>."), p("Both laptop &amp; phone show <b>COMPROMISED</b>, <b>Risk: 100/100</b>, and a <b>CRITICAL</b> alert in the table.")],
        [p("6"), p("Click <b>Clear / Remediate</b> on the laptop dashboard."), p("Device resets safely back to green <b>HEALTHY (Risk: 0/100)</b> after threat remediation.")],
        [p("7"), p("<i>(Optional)</i> Upload a real CICIoT2023 CSV → <b>Upload CSV &amp; Train</b>."), p("Dataset pill switches from Synthetic (24 feats) to <b>Real CICIoT2023 CSV (46 feats)</b> and retrains!")],
    ]
    story.append(_styled_table(demo_data, [0.9 * cm, 7.6 * cm, 8.9 * cm], header_bg=GREEN))

    story.append(Paragraph("<b>Step 5 — Optional Real Python Edge Node (Raspberry Pi or Android Termux):</b>", styles["h2"]))
    story.append(Paragraph(
        "pip install requests numpy cryptography<br/>"
        "curl -O http://&lt;LAPTOP_WIFI_IP&gt;:5000/agent.py<br/>"
        "python agent.py --server http://&lt;LAPTOP_WIFI_IP&gt;:5000 --device-id pi_01 --mode fl-train",
        styles["code"],
    ))
    story.append(Spacer(1, 0.25 * cm))
    story.append(_callout(
        "<b>Tip — Which External Devices Can You Use?</b><br/>"
        "• <b>Zero extra hardware needed:</b> Laptop (server) + Mobile phone (browser or Termux) on the same Wi-Fi.<br/>"
        "• <b>Optional IoT boards:</b> Raspberry Pi 3/4/5 (full FL + monitoring) or ESP32/NodeMCU (telemetry via <code>POST /api/ingest</code>).",
        styles,
        bg=LIGHT_AMBER,
        border=AMBER,
    ))
    story.append(PageBreak())

    # ===================== SECTION 8: VIVA Q&A BANK =====================
    story.append(Paragraph("8. Complete Viva Question &amp; Answer Bank (26 Q&amp;A)", styles["h1"]))
    story.append(Paragraph(
        "Practice these simple, clear answers — they cover every question staff typically ask about the project concept, "
        "tools, model, blockchain, storage, execution, and real-time monitoring:",
        styles["body"],
    ))

    qa_sections = [
        ("A. Project Concept &amp; Problem Statement", [
            ("Q1. What is the main objective of your project?",
             "To protect IoT networks from cyberattacks (malware, data theft, botnets, DDoS, port scans) by combining privacy-preserving Federated Learning (FedProx) with Blockchain-based verification, IPFS off-chain storage, and real-time compromised-device monitoring."),
            ("Q2. What problem exists in traditional Intrusion Detection Systems (IDS)?",
             "Traditional IDS collects all raw IoT data on one central server, which creates privacy risks, high bandwidth overhead, and a single point of failure."),
            ("Q3. What is the main enhancement over standard Federated Learning?",
             "Standard FL blindly trusts model updates from devices. Our system adds (1) on-chain ECDSA device identity verification, (2) IPFS + SHA-256 tamper detection, (3) poisoning-attack filtering before aggregation, and (4) real-time device-level compromise alerting."),
            ("Q4. What is the real-world use case of this project?",
             "Smart homes, hospitals (IoMT sensors), smart cities, and industrial IoT networks where user data is sensitive and infected devices must be found immediately."),
        ]),
        ("B. Tools, Libraries &amp; Model Architecture", [
            ("Q5. Which programming language and AI framework did you use?",
             "Python 3.14.6 with TensorFlow 2.22.0 / Keras 3.16.0 for the neural network, Flower (flwr) 1.46.0 for FL clients, and scikit-learn 1.10.0 for scaling and evaluation metrics."),
            ("Q6. What machine learning model and layers are used?",
             "A Multi-Layer Perceptron (MLP): Input (24 or 46 features) → Dense(128, ReLU) → Dropout(0.2) → Dense(64, ReLU) → Dropout(0.2) → Dense(32, ReLU) → Dense(5, Softmax)."),
            ("Q7. Why did you choose an MLP instead of a very large deep model?",
             "IoT devices have limited CPU and RAM. Our compact MLP trains fast (~51 KB serialized weights), runs real-time detection in milliseconds, and mirrors cleanly in pure NumPy for Raspberry Pi / edge devices."),
            ("Q8. Which optimizer, loss function, and metrics do you use?",
             "Adam optimizer (lr=0.003), Sparse Categorical Cross-Entropy loss plus the FedProx proximal term (μ=0.01), evaluated using Accuracy and macro F1-score."),
            ("Q9. Why did you choose Flask and Chart.js for the web dashboard?",
             "Flask 3.1.3 is lightweight and integrates directly with TensorFlow, Web3.py, and PyMongo in Python. Chart.js 4.4.3 renders clean real-time accuracy and threat-breakdown charts in any browser."),
        ]),
        ("C. Federated Learning &amp; FedProx", [
            ("Q10. What is Federated Learning in simple words?",
             "A method where multiple devices train an AI model locally on their own data and send only the learned weights (numbers) to build a shared global model — raw user data never leaves the device."),
            ("Q11. Why did you use FedProx instead of basic FedAvg?",
             "Real IoT devices have Non-IID (uneven, different) data. FedProx adds a proximal penalty (μ/2)||w − w_global||² to keep local updates from drifting too far away, giving better stability and accuracy."),
            ("Q12. How do you simulate Non-IID data across devices?",
             "Using a Dirichlet distribution (α = 0.5) over class labels, so each simulated device receives a realistic skewed mix of traffic types instead of identical balanced data."),
            ("Q13. What dataset does your project use?",
             "It natively supports real UNB CICIoT2023 CSV files (46 numeric features and all 34 official attack labels mapped to 5 classes). If no CSV is uploaded yet, it uses a built-in synthetic CICIoT2023-style generator (24 features, 6,000 samples)."),
        ]),
        ("D. Blockchain, Smart Contract &amp; Cryptography", [
            ("Q14. Why do you use Blockchain in this project?",
             "To remove blind trust. Every device registers its public key on-chain once, and every model update proof (CID, SHA-256 hash, signature, and validation decision) is permanently recorded as a tamper-proof audit trail."),
            ("Q15. Which smart contract language and blockchain tool do you use?",
             "Solidity 0.8.20 (compiled via py-solc-x 2.1.0) for ModelRegistry.sol, deployed on Ganache v7.9.2 (local Ethereum network, Chain ID 1337, port 8545) and accessed with Web3.py 8.0.0."),
            ("Q16. Is Ganache a real blockchain?",
             "Yes, Ganache runs a real local Ethereum Virtual Machine (EVM) with real blocks, gas, accounts, and transaction hashes. We use it locally so there are no real-money ETH fees; the exact same contract deploys to Sepolia or Ethereum Mainnet."),
            ("Q17. How do public and private keys verify a device?",
             "Each device generates an ECDSA (P-256) key pair. Its public key is stored on the blockchain during registration. Before submitting weights, it signs the SHA-256 hash with its secret private key. The server verifies the signature using the on-chain public key."),
        ]),
        ("E. IPFS &amp; Data Storage", [
            ("Q18. What is IPFS and why do you use it?",
             "IPFS (InterPlanetary File System, Kubo v0.43.2) is decentralized off-chain file storage. It stores large model weight files (.npz) and returns a unique Content Identifier (CID like Qm...)."),
            ("Q19. Why not store the model weights directly on the Blockchain?",
             "Blockchain storage is very expensive (high gas fees) and slow for large files. Storing heavy weights in IPFS and only the tiny CID + SHA-256 hash + signature on Ethereum keeps it fast, scalable, and cheap."),
            ("Q20. What is stored in MongoDB?",
             "MongoDB 8.3 (database: iot_fl_blockchain_ids) stores live dashboard data: devices, risk scores, FL round metrics, model validation logs, intrusion alerts, and recent traffic telemetry."),
        ]),
        ("F. Security Defense &amp; Real-Time Monitoring", [
            ("Q21. How do you detect a tampered model file?",
             "When the server downloads weights from IPFS, it recomputes the SHA-256 hash and compares it against the hash stored on-chain. If even one bit was changed, it rejects the update as HASH_MISMATCH_TAMPERED and flags the device."),
            ("Q22. How do you stop a model poisoning attack?",
             "Our SecureAggregator runs multi-layer checks before merging: (1) NaN/Inf check, (2) holdout validation accuracy gate, (3) cosine similarity outlier detection, (4) weight-norm ratio check, and (5) a post-merge global accuracy guard."),
            ("Q23. How does real-time monitoring find an infected physical device?",
             "Devices send live telemetry to POST /api/ingest. Our hybrid detector classifies full CICIoT2023 flows with the Keras MLP and raw byte/packet counters with behavioral thresholds. Any malicious flow raises that exact device's risk score (0–100) and marks it COMPROMISED."),
        ]),
        ("G. Execution &amp; Physical Devices", [
            ("Q24. How do you start the entire system?",
             "With one command: python run_project.py. It verifies MongoDB, launches Ganache (:8545) and IPFS (:5001), deploys/loads ModelRegistry.sol, runs baseline FL Round 1 if needed, and serves the dashboard on port 5000."),
            ("Q25. Can real physical devices connect and train?",
             "Yes! A mobile phone on the same Wi-Fi connects via http://&lt;LAPTOP_IP&gt;:5000/mobile. A Raspberry Pi or Android Termux node runs physical_device_agent.py (--mode live or --mode fl-train using pure NumPy FedProx + ECDSA signing)."),
            ("Q26. What if the dashboard shows a device as COMPROMISED — how do you recover?",
             "After isolating or cleaning the infected device, the administrator clicks 'Clear / Remediate' on that device's card (POST /api/devices/&lt;id&gt;/clear), resetting its risk score to 0 and status back to HEALTHY."),
        ]),
    ]

    for sec_title, items in qa_sections:
        story.append(Paragraph(sec_title, styles["h2"]))
        for q_text, a_text in items:
            story.append(Paragraph(q_text, styles["q"]))
            story.append(Paragraph(a_text, styles["a"]))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    print(f"PDF generated successfully: {OUTPUT_PDF}")


if __name__ == "__main__":
    build_pdf()
