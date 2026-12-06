# 🛡️ AEGIS — Personal Digital Safety Intelligence

**AEGIS** is a local-first, read-only personal cybersecurity intelligence platform built with **Python**, **Streamlit**, **SQLite**, **Plotly**, **scikit-learn**, **SHAP**, and **fpdf2** for Windows workstations. Designed for final-year Computer Science (AI & ML) demonstration and technical review, AEGIS separates deterministic security posture scoring from an explainable machine learning classifier while strictly preserving user privacy.

---

## Core Workspaces (10 Navigation Sections)

1. **Overview**: Unified `0–100` Safety Score, Risk Tier (`LOW`, `MEDIUM`, `HIGH`, `UNASSESSED`), Assessment Coverage %, Automated Observations, Open Unresolved Findings, interactive gauge/pillar/trend/risk-distribution/coverage charts, prioritized recommendations with resolution status, and guided empty states.
2. **PermissionGuard**: Evaluates declared application permissions (`Accessibility`, `SMS`, `Call Logs`, `Camera`, `Microphone`, `Location`, `Contacts`, `Files`) against stated functional purpose, displaying risk categories, individual permission risk contributions, *why-sensitive* explanations, and side-by-side Random Forest + TreeSHAP analysis.
3. **Account Security**: Evaluates credential hygiene (password reuse, Multi-Factor Authentication, password manager usage, recovery readiness, passphrases) with a strict **zero password collection** guarantee.
4. **Extension Scanner**: Read-only local Chromium profile inspection (`Microsoft Edge`, `Google Chrome`, `Brave` when readable), manual `manifest.json` upload/paste analyzer, benchmark samples, and manual review.
5. **Device Security**: Read-only Windows PowerShell/CIM inspection for **Windows Firewall**, **Microsoft Defender / SecurityCenter2 AV**, **BitLocker / Device Encryption**, **Windows Updates** (>90-day staleness detection), and **Screen Lock**, plus a manual checklist. **Unknown checks are never marked secure.**
6. **Risk Intelligence**: Transparent scoring methodology (`25%` equal pillar weights, deduplicated findings/recommendations), module-wise risk contributions, and the **ML & SHAP Explainability Lab**.
7. **Security History**: Parameterized SQLite persistence (`aegis.db`), longitudinal score trends, side-by-side historical **Security Comparison** (`IMPROVED` / `DETERIORATED` / `UNCHANGED`), full audit log, and interactive **Unresolved Findings Tracker**.
8. **Reports**: Live executive preview and downloadable branded **AEGIS PDF Report** including coverage, module breakdowns, identified findings, prioritized recommendations, and explicit assessment limitations.
9. **AEGIS Assistant**: Interactive digital safety assistant that explicitly separates **Actual Assessment Information** (observed from SQLite & active scans) from **General Guidance**, working 100% offline with optional environment-variable AI API support.
10. **Settings**: Privacy invariants, scoring conventions, optional env-var AI API status (`AEGIS_AI_API_KEY` / `OPENAI_API_KEY`), database statistics, and history maintenance.

---

## Architecture Overview

```text
AEGIS/
├── app.py                          # Streamlit entry point & 10-section router
├── requirements.txt                # Python dependencies
├── .gitignore                      # Excludes .venv, aegis.db, backup/, secrets, PDFs
├── aegis.db                        # Local SQLite database (auto-initialized)
├── modules/
│   ├── assessments.py              # Deterministic rule engines (PermissionGuard, Account, Manual Ext/Device)
│   ├── risk_engine.py              # UnifiedRiskEngine (weights, classification, deduplication)
│   ├── database.py                 # Parameterized SQLite CRUD, trends, comparisons, findings_tracker
│   ├── extension_scanner.py        # Read-only local Chromium manifest scanner & JSON parser
│   ├── windows_scanner.py          # Read-only PowerShell/CIM Windows security checks
│   ├── ml_engine.py                # RandomForestClassifier + TreeSHAP on AAPR-v1 synthetic benchmark
│   ├── pdf_report.py               # fpdf2 executive PDF report builder with limitations section
│   ├── assistant.py                # Offline-first AEGIS Assistant (+ optional env-var AI API)
│   ├── ui_components.py            # Enterprise SOC theme CSS, SVG shield logo, Plotly visualizations
│   └── pages/                      # Modular Streamlit page renderers (10 sections)
└── tests/                          # Unit & Streamlit AppTest navigation smoke tests
```

---

## Scoring Direction & Risk Classification

- **Safety Score (`0–100`)**: **Higher scores indicate better security** (lower risk).
  - `75 – 100`: **LOW Risk**
  - `50 – 74`: **MEDIUM Risk**
  - `0 – 49`: **HIGH Risk**
  - `None`: **UNASSESSED / UNKNOWN**
- **Risk Exposure (`0–100`)**: Complementary metric computed as `100 - Safety Score`.
- **Composite Weighting**: Equal `25%` weights across the four pillars (`App Permissions`, `Account Security`, `Browser Extensions`, `Device / Windows Security`), re-normalized across assessed pillars only while displaying explicit coverage percentage.

---

## Machine Learning Documentation (`modules/ml_engine.py`)

AEGIS separates deterministic rule-based security scoring from its experimental ML component:

- **Dataset (`AAPR-v1`)**: A **synthetically generated academic benchmark dataset** (`240` profiles, `random_state=42`) modeling 4 app categories (`Utility/Tool`, `Messaging`, `Navigation`, `Media/Camera`) and 8 binary permissions (`12` features + binary target `is_high_risk`).
- **Model & Split**: Stratified 75/25 split (`180` train / `60` test) using `RandomForestClassifier(n_estimators=100, max_depth=5, class_weight="balanced", random_state=42)`.
- **Observed Benchmark Metrics** (on the synthetic `AAPR-v1` test split):
  - Held-out Accuracy: `100.0%` | Precision: `100.0%` | Recall: `100.0%` | F1-Score: `100.0%` | ROC-AUC: `100.0%`
  - 5-Fold Stratified CV Accuracy (train set): `99.44% ± 1.11%`
  - *Note:* High metrics reflect clean separability of the synthetic `AAPR-v1` generation rules rather than real-world malware telemetry.
- **Explainability**: Local feature contributions are computed using `shap.TreeExplainer`.

---

## Installation & Execution (Windows)

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the Streamlit application
streamlit run app.py
```

### Optional External AI API for AEGIS Assistant
AEGIS Assistant works **100% offline** by default. To optionally enable LLM-augmented answers without storing keys in code or SQLite, set environment variables before launching Streamlit:

```powershell
$env:AEGIS_AI_API_KEY="your-api-key"
# Optional overrides:
# $env:AEGIS_AI_BASE_URL="https://api.openai.com/v1/chat/completions"
# $env:AEGIS_AI_MODEL="gpt-4o-mini"
streamlit run app.py
```

### Running Tests

```powershell
python -m unittest discover -s tests -v
```

---

## Known Limitations

- **Windows-Specific OS Scanner**: `windows_scanner.py` uses Windows PowerShell/CIM; non-Windows systems report `UNKNOWN` and should use the Manual Device Checklist.
- **Privilege Constraints**: Without administrator rights, `Get-BitLockerVolume` or certain WMI providers may restrict access; AEGIS transparently reports `UNKNOWN` rather than assuming safety.
- **Browser Scanning Scope**: Local profile scanning inspects readable Chromium profiles (`Edge`, `Chrome`, `Brave`). Firefox `.xpi` archives are not auto-scanned; paste or upload `manifest.json` instead.
- **Synthetic ML Benchmark**: `AAPR-v1` models 8 static permissions and 4 app categories; unseen categories fall back to the general utility baseline.

---

## Future Scope

- Augment `AAPR-v1` with real-world labeled Android/desktop manifest datasets.
- Add Firefox WebExtension `.xpi` inspection and cross-platform macOS/Linux system posture adapters.
- Add scheduled local posture snapshots and change-alert notifications.
- Optional SQLCipher encryption for local `aegis.db` storage.
