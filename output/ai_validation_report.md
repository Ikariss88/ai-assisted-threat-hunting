# AI Validation & Hallucination Audit Report

I ran `ThreatHuntAgent` (`gemini-3.5-flash`, `temperature=0.1`) across three live Splunk hunts (`4,921` total rows queried from `192.168.56.102:8089`). Each notebook sanitized log payloads via `sanitize_log_text()`, checked claims against pandas DataFrames with `validate_ai_findings()` and `validate_iocs()`, and exported Gemini prose entities to [llm_cited_iocs.json](./llm_cited_iocs.json). An independent verifier then audited every cited entity against `6,350` live Splunk events (`index=sysmon OR index=wineventlog`) in [verifier_ioc_audit.json](./verifier_ioc_audit.json).

## 1. Measured Hunt Performance & Latency

| Hunt Notebook | Data Source | Live Rows | Gemini Calls | Total Latency (s) | Mean Latency (s) | Claims Verified | Synthetic Rejected | Output Artifact |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| [Hunt-01-Credential-Abuse.ipynb](../notebooks/Hunt-01-Credential-Abuse.ipynb) | `splunk_live` | 2,324 | 2 | 50.035 | 25.018 | 4 / 4 real | 1 (`mimikatz_ghost.exe`) | [hunt01_validation.json](./hunt01_validation.json) |
| [Hunt-02-C2-Beaconing.ipynb](../notebooks/Hunt-02-C2-Beaconing.ipynb) | `splunk_live` | 117 | 1 | 19.317 | 19.317 | 3 / 3 real | 1 (`203.0.113.99`) | [hunt02_validation.json](./hunt02_validation.json) |
| [Hunt-03-LOLBin-AI.ipynb](../notebooks/Hunt-03-LOLBin-AI.ipynb) | `splunk_live` | 2,480 | 2 | 38.250 | 19.125 | 6 / 6 real | 1 (`evil-dropper.exe`) | [hunt03_validation.json](./hunt03_validation.json) |
| **Total / Aggregate** | `splunk_live` | **4,921** | **5** | **107.602** | **21.520** | **13 / 13 real** | **3 / 3 rejected** | [hunt_intelligence_stix21.json](./hunt_intelligence_stix21.json) |

## 2. Independent Raw-Splunk IOC Audit Summary

The verifier queried `6,350` raw Splunk events and tested `109` unique `(category, entity)` pairs from Gemini prose across all three hunts:

| Hunt | Audited | `CONFIRMED` | `CONFIRMED_VIA_BASE64_DECODE` | `ANALYTICAL_CLASSIFICATION` | `HALLUCINATED / NOT_FOUND` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Hunt-01-Credential-Abuse | 43 | 40 | 0 | 1 (`T1078.003`) | 2 (`0x1010`, `0x1438`) |
| Hunt-02-C2-Beaconing | 13 | 12 | 0 | 1 (`T1071.001`) | 0 |
| Hunt-03-LOLBin-AI | 53 | 49 | 3 | 1 (`T1033`) | 0 |
| **Total** | **109** | **101** | **3** | **3** | **2** |

Gemini cited `0x1010` and `0x1438` in Hunt 01 from general LSASS reference knowledge rather than host telemetry. Live Sysmon `EventCode=10` logs contain seven `GrantedAccess` values: `0x1000` (1,636), `0x1400` (90), `0x1410` (13), `0x101000` (12), `0x1fffff` (7), `0x100000` (1), and `0x3000` (1). I removed `0x1010` and `0x1438` (plus unverified `0x143a`, `0x1f1fff`, and `0x1f3fff`) from [win_lsass_dump_procdump_access.yml](../detections/sigma/win_lsass_dump_procdump_access.yml) and [win_lsass_dump_comsvcs_rundll32.yml](../detections/sigma/win_lsass_dump_comsvcs_rundll32.yml), and rebuilt [hunt_intelligence_stix21.json](./hunt_intelligence_stix21.json) (`30` STIX 2.1 objects) and `11` Sigma rules under [detections/sigma/](../detections/sigma/) using confirmed indicators.

## 3. Complete IOC-by-IOC Raw-Splunk Audit

| Hunt | Category | Entity | Raw Count | B64 Count | Verdict |
| :--- | :--- | :--- | :---: | :---: | :--- |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `lsass.exe` | 1768 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `rundll32.exe` | 30 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `MsMpEng.exe` | 1428 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `svchost.exe` | 573 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `services.exe` | 385 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `CompatTelRunner.exe` | 1431 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `MicrosoftEdgeUpdate.exe` | 7 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `VBoxService.exe` | 311 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `procdump.exe` | 11 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `ProcDump64.exe` | 8 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `processes_and_binaries` | `comsvcs.dll` | 4 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\AtomicRedTeam\ExternalPayloads\procdump.exe` | 6 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Users\ikaris88\AppData\Local\Temp\PDMD0FB.tmp\ProcDump64.exe` | 7 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\System32\rundll32.exe` | 29 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Program Files\Windows Defender\MsMpEng.exe` | 1425 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\system32\svchost.exe` | 570 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\System32\VBoxService.exe` | 300 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe` | 6 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\system32\CompatTelRunner.exe` | 1431 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\system32\services.exe` | 302 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Users\ikaris88\AppData\Local\Temp\PDMD0FB.tmp\` | 7 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `file_paths` | `C:\Windows\System32\svchost.exe` | 570 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `usernames` | `WIN10-TARGET\ikaris88` | 559 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `usernames` | `NT AUTHORITY\SYSTEM` | 3790 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `usernames` | `NT AUTHORITY\NETWORK SERVICE` | 10 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `usernames` | `ikaris88` | 816 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1000` | 1636 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1410` | 13 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x101000` | 12 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1fffff` | 7 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1400` | 90 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x100000` | 1 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x3000` | 1 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1010` | 0 | 0 | `HALLUCINATED / NOT_FOUND` |
| Hunt-01-Credential-Abuse | `access_masks` | `0x1438` | 0 | 0 | `HALLUCINATED / NOT_FOUND` |
| Hunt-01-Credential-Abuse | `command_substrings` | `comsvcs.dll, MiniDump` | 2 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `command_substrings` | `comsvcs.dll` | 4 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `command_substrings` | `MiniDump` | 3 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `command_substrings` | `Atomic Red Team` | 6 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `mitre_techniques` | `T1003.001` | 2 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `mitre_techniques` | `T1078.003` | 0 | 0 | `ANALYTICAL_CLASSIFICATION` |
| Hunt-01-Credential-Abuse | `mitre_techniques` | `T1218.011` | 3 | 0 | `CONFIRMED` |
| Hunt-01-Credential-Abuse | `mitre_techniques` | `T1110` | 1 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `ips` | `192.168.56.102` | 24 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `ips` | `150.171.110.97` | 27 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `ips` | `104.83.198.44` | 11 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `ports` | `8000` | 16 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `ports` | `443` | 45 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `domains` | `raw.githubusercontent.com` | 9 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `domains` | `codeload.github.com` | 3 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `domains` | `cdn.oneget.org` | 3 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `domains` | `www.powershellgallery.com` | 3 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `processes_and_binaries` | `powershell.exe` | 686 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `mitre_techniques` | `T1071.001` | 0 | 0 | `ANALYTICAL_CLASSIFICATION` |
| Hunt-02-C2-Beaconing | `mitre_techniques` | `T1059.001` | 15 | 0 | `CONFIRMED` |
| Hunt-02-C2-Beaconing | `mitre_techniques` | `T1105` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `vboxservice.exe` | 311 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `powershell.exe` | 686 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `cmd.exe` | 215 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `splunkd.exe` | 387 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `splunk.exe` | 140 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `AtomicRedTeam.exe` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `reg.exe` | 8 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `lsass-comsvcs.dmp` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `comsvcs.dll` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `csrss.exe` | 9 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `notepad.exe` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `systeminfo.exe` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `ipconfig.exe` | 1 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `whoami.exe` | 28 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `msiexec.exe` | 156 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `rundll32.exe` | 30 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `processes_and_binaries` | `mavinject.exe` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `file_paths` | `C:\Path\AtomicRedTeam.exe` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `file_paths` | `C:\Path\` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `usernames` | `NT SERVICE\SplunkForwarder` | 437 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `usernames` | `WIN10-TARGET\ikaris88` | 559 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `usernames` | `NT AUTHORITY\SYSTEM` | 3790 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `usernames` | `WIN10-TARGET\Administrator` | 239 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `usernames` | `ikaris88` | 816 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `registry_paths` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `registry_paths` | `\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `registry_paths` | `\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\` | 6 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `REG ADD` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `REG DELETE` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Remove-Item $env:TEMP\lsass-comsvcs.dmp` | 1 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Remove-Item $env:TEMP\lsass-comsvcs.dmp -ErrorAction Ignore` | 1 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Get-Service SplunkForwarder` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `\\VBOXSVR\lab-repo\scripts\setup-windows` | 0 | 3 | `CONFIRMED_VIA_BASE64_DECODE` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Select-String` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `New-ScheduledTaskAction` | 1 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `C:\AtomicRedTeam\invoke-atomicredteam` | 8 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `C:\AtomicRedTeam\atomics\T1059.001` | 0 | 1 | `CONFIRMED_VIA_BASE64_DECODE` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Write-Host "=== T1055.001 ===` | 0 | 1 | `CONFIRMED_VIA_BASE64_DECODE` |
| Hunt-03-LOLBin-AI | `command_substrings` | `ipconfig /all` | 5 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `grpconv -o` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `comsvcs.dll` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `MiniDump` | 3 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `MsXml2` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `Atomic Red Team` | 6 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `command_substrings` | `lsass-comsvcs.dmp` | 4 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1059.001` | 15 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1055.001` | 7 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1547.001` | 5 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1003.001` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1055` | 44 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1082` | 2 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1016` | 1 | 0 | `CONFIRMED` |
| Hunt-03-LOLBin-AI | `mitre_techniques` | `T1033` | 0 | 0 | `ANALYTICAL_CLASSIFICATION` |

## 4. Security Controls & Output Artifacts

- **Secrets Isolation**: [config.py](../src/config.py) loads `GEMINI_API_KEY` and `SPLUNK_PASS` from `.env`; notebooks and JSON reports omit credentials.
- **Prompt-Injection Defense**: `sanitize_log_text()` strips control characters and neutralizes embedded override tokens (`ignore previous instructions`, `system:`, `### SYSTEM`) before sending command lines to Gemini.
- **STIX 2.1 Bundle**: [stix_generator.py](../src/stix_generator.py) exported `30` objects (`1` Identity, `1` Report, `10` Indicators, `8` AttackPatterns, `10` Relationships) to [hunt_intelligence_stix21.json](./hunt_intelligence_stix21.json).
- **Sigma Detections**: Eleven YAML rules in [detections/sigma/](../detections/sigma/) use unique UUIDv4 identifiers and match verified telemetry.
