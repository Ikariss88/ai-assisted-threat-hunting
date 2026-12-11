# AI-Assisted Threat Hunting with Jupyter Notebooks, Gemini & Splunk

I built a human-supervised threat hunting framework in Python and JupyterLab that pairs **Splunk Enterprise 9.2.1** telemetry with **Gemini (`gemini-3.5-flash`)** for statistical anomaly analysis, hallucination validation, **STIX 2.1** intelligence export, and **Sigma** detection engineering.

## Table of Contents

1. [Architecture](#architecture)
2. [Framework Controls](#framework-controls)
3. [Measured Hunt Results](#measured-hunt-results)
4. [Executed Threat Hunts](#executed-threat-hunts)
5. [STIX 2.1 Intelligence & Sigma Rules](#stix-21-intelligence--sigma-rules)
6. [Quick Start](#quick-start)

---

## Architecture

![AI-Assisted Threat Hunting Pipeline](./visualizations/architecture_flow.png)

`SplunkConnector` queries live Windows Event Logs (`index=wineventlog`) and Sysmon XML logs (`index=sysmon`) from `192.168.56.102:8089` via `splunklib`, falling back to CSV snapshots in `data/` when the VM is offline. `ThreatHuntAgent` sanitizes statistical summaries, calls `gemini-3.5-flash` at `temperature=0.1`, and passes candidate IOCs through `validate_ai_findings()` and `validate_iocs()` before generating STIX 2.1 bundles and Sigma YAML rules.

---

## Framework Controls

- **Prompt-Injection Defense (`src/ai_hunt_agent.py`)**: `sanitize_log_text()` strips control characters and redacts embedded instruction overrides inside untrusted `CommandLine` and `TargetObject` strings before calling Gemini.
- **Hallucination Guard (`validate_ai_findings`, `validate_iocs`)**: Cross-checks every AI-referenced binary, user, IP, port, command substring, and registry path against raw pandas DataFrames, marking unverified claims `HALLUCINATED / NOT_FOUND`.
- **Reproducible Data Layer (`src/splunk_connector.py`)**: Queries live Splunk REST (`splunk_live`) and ships verified CSV snapshots (`hunt01_credential_abuse.csv`: 2,270 rows; `hunt02_network_beaconing.csv`: 117 rows; `hunt03_lolbin_processes.csv`: 2,457 rows).
- **Secrets Isolation (`.env`, `.gitignore`)**: Loads `GEMINI_API_KEY` and `SPLUNK_PASS` via `python-dotenv` with zero credentials stored in notebooks, JSON outputs, or Git history.

---

## Measured Hunt Results

Across three live Splunk hunts, Gemini (`gemini-3.5-flash`) processed five analysis requests across `4,921` telemetry rows in `107.602s` total (`21.520s` mean latency per call). Each hunt checked real indicators against raw DataFrames and tested one synthetic unverified indicator (`mimikatz_ghost.exe`, `203.0.113.99`, `evil-dropper.exe`) to verify automated rejection.

| Hunt | Live Rows | Gemini Calls | Latency (s) | Confirmed Claims | Rejected Synthetic Claims | Full Report |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| [Hunt 01: Credential Abuse](./notebooks/Hunt-01-Credential-Abuse.ipynb) | 2,324 | 2 | 50.035 | 4 / 4 real | 1 (`mimikatz_ghost.exe`) | [hunt01_validation.json](./output/hunt01_validation.json) |
| [Hunt 02: C2 Beaconing](./notebooks/Hunt-02-C2-Beaconing.ipynb) | 117 | 1 | 19.317 | 3 / 3 real | 1 (`203.0.113.99`) | [hunt02_validation.json](./output/hunt02_validation.json) |
| [Hunt 03: LOLBin Abuse](./notebooks/Hunt-03-LOLBin-AI.ipynb) | 2,480 | 2 | 38.250 | 6 / 6 real | 1 (`evil-dropper.exe`) | [hunt03_validation.json](./output/hunt03_validation.json) |
| **Aggregate** | **4,921** | **5** | **107.602** | **13 / 13 real** | **3 / 3 rejected** | [ai_validation_report.md](./output/ai_validation_report.md) |

### Raw-Splunk LLM Hallucination Audit

An independent verifier extracted all Gemini prose entities into [llm_cited_iocs.json](./output/llm_cited_iocs.json) and checked `109` unique `(category, entity)` pairs against `6,350` live Splunk events (`index=sysmon OR index=wineventlog`) in [verifier_ioc_audit.json](./output/verifier_ioc_audit.json):

- **`101` `CONFIRMED`**: Matched raw Splunk events (`40` in Hunt 01, `12` in Hunt 02, `49` in Hunt 03).
- **`3` `CONFIRMED_VIA_BASE64_DECODE`**: Matched UTF-16LE `-EncodedCommand` payloads (`\\VBOXSVR\lab-repo\scripts\setup-windows`, `C:\AtomicRedTeam\atomics\T1059.001`, `Write-Host "=== T1055.001 ===`).
- **`3` `ANALYTICAL_CLASSIFICATION`**: MITRE ATT&CK taxonomy tags applied by Gemini (`T1078.003`, `T1071.001`, `T1033`).
- **`2` `HALLUCINATED / NOT_FOUND`**: `0x1010` and `0x1438` in Hunt 01 (`0` Splunk matches). Gemini cited them from general LSASS documentation rather than host logs, which show `0x1000`, `0x1400`, `0x1410`, `0x101000`, `0x1fffff`, `0x100000`, and `0x3000`. I stripped `0x1010` and `0x1438` from the Sigma rules and built STIX indicators from verified telemetry.

---

## Executed Threat Hunts

### Hunt 01: Credential Abuse & LSASS Memory Access ([Hunt-01-Credential-Abuse.ipynb](./notebooks/Hunt-01-Credential-Abuse.ipynb))

Correlates Windows Security events (`4624`: 247, `4672`: 235, `4648`: 77, `4625`: 5) with Sysmon Event ID `10` (`1,760` events) on `win10-target`. Isolates `5` high-privilege LSASS access events under `WIN10-TARGET\ikaris88` (`procdump.exe` `0x1fffff`, `ProcDump64.exe` `0x1fffff`, `rundll32.exe` `comsvcs.dll` `0x1410` and `0x1fffff`) from noisy `MsMpEng.exe` and `svchost.exe` background scans.

![Hunt 01 Authentication and LSASS Heatmap](./visualizations/hunt01_auth_heatmap.png)

### Hunt 02: Periodic HTTP C2 Beaconing ([Hunt-02-C2-Beaconing.ipynb](./notebooks/Hunt-02-C2-Beaconing.ipynb))

Analyzes `117` Sysmon network and DNS events (`EventCode=3`: 63, `EventCode=22`: 54) by computing inter-arrival deltas per `(Image, DestinationIp, DestinationPort)` tuple. Flags `powershell.exe -> 192.168.56.102:8000` across `16` connections (`14` active-session deltas, mean `4.071s`, std `0.267s`, CV `0.0656`), separating the periodic beacon from irregular TLS downloads (`150.171.110.97:443`, CV `1.7516`).

![Hunt 02 Periodic HTTP Beaconing Analysis](./visualizations/hunt02_c2_beaconing.png)

### Hunt 03: LOLBin Lineage & Persistence ([Hunt-03-LOLBin-AI.ipynb](./notebooks/Hunt-03-LOLBin-AI.ipynb))

Inspects `2,480` Sysmon Event ID `1`, `8`, and `13` records across nine target binaries (`cmd.exe`: 129, `powershell.exe`: 56, `whoami.exe`: 28, `reg.exe`: 6, `rundll32.exe`: 5, `msiexec.exe`: 4, `systeminfo.exe`: 2, `ipconfig.exe`: 1, `mavinject.exe`: 1). Identifies `MsXml2.ServerXmlHttp` + `IEX`, `-EncodedCommand`, `mavinject.exe -> notepad.exe` (`T1055.001`), `rundll32.exe comsvcs.dll` (`T1003.001`), and `reg.exe` persistence (`T1547.001`).

![Hunt 03 LOLBin Execution and Lineage](./visualizations/hunt03_lolbin_analysis.png)

---

## STIX 2.1 Intelligence & Sigma Rules

- **STIX 2.1 Bundle ([hunt_intelligence_stix21.json](./output/hunt_intelligence_stix21.json))**: Contains `30` verified STIX 2.1 objects (`1` Identity, `1` Report, `10` Indicators, `8` AttackPatterns, and `10` Relationships) across `T1059.001`, `T1055.001`, `T1003.001`, `T1218.011`, `T1082`, `T1016`, `T1547.001`, and `T1071.001`.
- **Sigma Detection Rules ([detections/sigma/](./detections/sigma/))**: Eleven YAML rules with unique UUIDv4 IDs matching verified telemetry:
  1. [win_powershell_encoded_command.yml](./detections/sigma/win_powershell_encoded_command.yml) (`T1059.001`)
  2. [win_powershell_msxml_download_cradle.yml](./detections/sigma/win_powershell_msxml_download_cradle.yml) (`T1059.001`)
  3. [win_process_injection_mavinject_createremotethread.yml](./detections/sigma/win_process_injection_mavinject_createremotethread.yml) (`T1055.001`)
  4. [win_lsass_dump_procdump_access.yml](./detections/sigma/win_lsass_dump_procdump_access.yml) (`T1003.001`)
  5. [win_lsass_dump_comsvcs_rundll32.yml](./detections/sigma/win_lsass_dump_comsvcs_rundll32.yml) (`T1003.001`)
  6. [win_recon_rapid_system_discovery_burst.yml](./detections/sigma/win_recon_rapid_system_discovery_burst.yml) (`T1082`, `T1016`, `T1033`)
  7. [win_registry_run_key_persistence_reg_exe.yml](./detections/sigma/win_registry_run_key_persistence_reg_exe.yml) (`T1547.001`)
  8. [win_network_periodic_http_c2_beaconing.yml](./detections/sigma/win_network_periodic_http_c2_beaconing.yml) (`T1071.001`)
  9. [win_auth_special_privileges_logon_correlation.yml](./detections/sigma/win_auth_special_privileges_logon_correlation.yml) (`T1078.003`, `T1110`)
  10. [win_lolbin_suspicious_parent_child_execution.yml](./detections/sigma/win_lolbin_suspicious_parent_child_execution.yml) (`T1218.011`)
  11. [win_lsass_dump_comsvcs_commandline.yml](./detections/sigma/win_lsass_dump_comsvcs_commandline.yml) (`T1003.001`, `T1218.011`)

---

## Quick Start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
jupyter lab
```
