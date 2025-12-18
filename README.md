<!-- Cover image -->
![Cover](cover.png)

# PCAP AI Analyzer

PCAP AI Analyzer is a lightweight, browser‑based tool (Streamlit) for quick PCAP inspection.

**Repo layout (important files)**
- `app/` — application package; primary entrypoint: `app/main.py`.
- `config/port_maps/` — JSON files with protocol and service mappings.
- `requirements.txt` — Python dependencies.
- `tests/` — pytest test suite.

**Features**

- Protocol breakdown: counts packets by protocol and shows a summary table.
- Top talkers: computes bytes sent/received per host and highlights the highest consumers.
- Bandwidth reasoning: heuristically maps ports to services to explain bandwidth usage.
- Port‑scan detection: simple heuristic to flag hosts contacting many unique destination ports.
- Anomaly detection: Isolation Forest scoring on packet‑level features (length, inter‑arrival time).
- Configurable port/service mappings via JSON files in `config/port_maps/`.
 - Snort alert ingestion: upload Snort alert logs (fast/text or JSON-lines) to correlate IDS alerts with PCAP packets.

**Installation**

Follow the steps below for your platform. These instructions assume you are working from the project root directory.

Windows

```powershell
# Create a virtual environment
python -m venv .venv
# Activate it (PowerShell)
.venv\Scripts\Activate.ps1
# Install dependencies
pip install -r requirements.txt
```

macOS / Linux

```bash
# Create a virtual environment (use python3 if needed)
python3 -m venv .venv
# Activate it
source .venv/bin/activate
# Install dependencies
pip install -r requirements.txt
```

Notes

- Use Python 3.10 or 3.11 for best compatibility with binary wheels (pandas, scikit-learn).
- If you prefer conda, create an environment and install the packages listed in `requirements.txt`.

**Quick start (Windows, from project root)**

- Create and activate the virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

- Install dependencies:

```powershell
pip install -r requirements.txt
```

- Run the Streamlit UI (recommended):

```powershell
streamlit run app\main.py
```

Or run the app module directly (works inside venv):

```powershell
python -m app.main
```

Open the local URL printed by Streamlit (usually http://localhost:8501).

**Running tests**

- With the venv active, run:

```powershell
python -m pytest -q
```

**Configuration**
- Port/protocol mappings are located in `config/port_maps/services.json` and `config/port_maps/protocols.json`. Edit these JSON files to adjust service labels or add ports.

Snort ingestion
- The UI accepts Snort alert logs (plain text fast.log style or JSON-lines). Upload the alert file in the "Snort Alerts" panel to see parsed alerts and correlate them with an uploaded PCAP.

Unified2 (binary) support
- The app can parse Snort/Barnyard2 unified2 binary alert files if an external
	Python library is installed. Install a compatible package, for example:

	```powershell
	pip install python-unified2
	```

	After installing, use the "Snort Alerts" uploader to provide a unified2 file
	(the UI will accept the file and attempt to parse it). If the optional
	dependency is missing, the app will show an informative error.


**FAQ**

### Why do I need Python 3.10 or 3.11?

Many dependencies (notably `pandas` and `scipy`) publish prebuilt wheels for stable Python releases. Using Python 3.10 or 3.11 avoids long source builds and reduces installation friction on Windows and macOS.

### Can I integrate Suricata or Snort into this app?

Yes. The project is designed to be extensible: you can run Suricata/Snort separately and feed their logs or alerts into the app's data pipeline for richer detection and correlation.

### Does the app handle large PCAP files?

The app loads PCAPs into memory and is meant for small‑to‑medium captures (tens of MB). For multi‑GB captures, pre‑process with Zeek, Suricata, or other tools and import summarized outputs.

**Notes & troubleshooting**
- If imports fail when running `python app/main.py`, run the module with `python -m app.main` or ensure you launched the command from the project root.
- For large PCAPs, consider pre‑processing with Zeek or Suricata; this tool is intended for small‑to‑medium captures.

**Contributing**

Contributions are welcome. A suggested workflow:

Ideas for improvement include:

- Adding support for Suricata/Snort log ingestion to correlate alerts with PCAP data.
- Incorporating more advanced anomaly‑detection algorithms or pre‑trained models.
- Improving UI responsiveness and memory usage for larger captures.
- Adding example PCAPs and CI to exercise parsing and analysis end‑to‑end.

