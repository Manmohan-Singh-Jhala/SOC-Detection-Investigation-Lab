
# Investigation 004: DNS Activity Analysis

## 1. Investigation Overview

| Field | Details |
|---|---|
| Investigation ID | 004 |
| Title | DNS Activity Analysis |
| Log Source | Microsoft Sysmon |
| Event IDs | 1, 3, 22 |
| Platform | Windows 10 |
| Tools | Sysmon, Windows Event Viewer, PowerShell |
| Investigation Date | 27 December 2026 |
| Severity | Informational |
| Final Verdict | Benign |

## 2. Objective

The objective of this investigation was to analyze DNS activity using Sysmon Event ID 22 and correlate it with process creation (Event ID 1) and network connection activity (Event ID 3).

The investigation focused on:

- Identifying which process performed the DNS query.
- Identifying the queried domain and query result.
- Correlating DNS activity with the process creation event.
- Checking whether the same process established a network connection.
- Distinguishing related activity from unrelated background network traffic.

## 3. Sysmon Configuration

Initially, no DNS query events were being captured because the active Sysmon configuration did not contain a DnsQuery filtering rule.

The configuration was updated by adding:

```xml
<DnsQuery onmatch="exclude" />
```

The existing NetworkConnect rules were preserved.

After reloading the configuration, DNS event collection was tested using:

```powershell
Resolve-DnsName example.com -Type A
```

The test successfully generated Sysmon Event ID 22.

## 4. Event ID 1 — Process Creation

**Purpose:** Identify the process responsible for the DNS activity.

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Process | powershell.exe |
| Process ID | 6988 (local evidence only) |
| Process Creation Time | 27-12-2026 21:14:36 |
| UTC Time | 2026-12-27 15:44:36.808 |
| Parent Process | explorer.exe |
| Integrity Level | High |
| Command Line | powershell.exe |

### Analysis

Sysmon Event ID 1 recorded the creation of a Windows PowerShell process.

The parent process was Windows Explorer (`explorer.exe`).

The process creation event did not show additional command-line arguments.

The same PowerShell process was later associated with the DNS query recorded in Event ID 22.

**Observation:** The process creation event provides the process context needed to investigate the subsequent DNS activity.

## 5. Event ID 22 — DNS Query

**Purpose:** Identify the domain queried by the process and determine whether the DNS request succeeded.

| Field | Observed Value |
|---|---|
| Event ID | 22 |
| Process | powershell.exe |
| Process ID | 6988 (local evidence only) |
| Query Name | example.com |
| Query Type | A |
| Query Status | 0 |
| Query Result | Two IPv4 addresses returned |
| Event Time | 27-12-2026 21:23:14 |
| UTC Time | 2026-12-27 15:53:12.223 |

### Analysis

Sysmon Event ID 22 recorded a DNS query for `example.com`.

The query was initiated by Windows PowerShell.

The QueryStatus value was `0`, indicating that the DNS query completed successfully.

The DNS response contained two IPv4 addresses.

The queried domain was `example.com`, which was used as a controlled test domain during this investigation.

**Observation:** The DNS query was successful and was associated with the previously identified PowerShell process.

## 6. Event ID 3 — Network Connection Correlation

**Purpose:** Determine whether the same PowerShell process established a network connection after the DNS query.

A time-window investigation was performed for:

- Start: 27-12-2026 21:20:00
- End: 27-12-2026 21:26:00

Multiple network connection events were observed during this period.

### Observed Network Activity

| Process | Protocol | Destination Port | Observation |
|---|---|---|---|
| chrome.exe | UDP/TCP | 443 | Multiple connections |
| svchost.exe | TCP | 443 | Network activity observed |
| smartscreen.exe | TCP | 443 | Network activity observed |
| FileCoAuth.exe | TCP | 443 | Network activity observed |
| OneDrive.Sync.Service.exe | TCP | 443 | Network activity observed |

These events belonged to processes other than the PowerShell process under investigation.

### Process-Level Correlation

A separate Event ID 3 query was performed using the PowerShell process GUID obtained from Event ID 1 and Event ID 22.

**Result:** No matching Event ID 3 event was returned for that PowerShell process.

### Analysis

Although multiple network connections were recorded during the investigation window, none were associated with the PowerShell process that performed the DNS query.

The observed Chrome, Windows SmartScreen, OneDrive and Service Host connections were separate process activities.

There is no evidence in the captured Sysmon Event ID 3 logs that the investigated PowerShell process established a network connection.

**Important:** The DNS response addresses must not be treated as confirmed connection destinations because no matching network connection event was found for the PowerShell process.

## 7. Event Correlation Summary

| Event ID | Evidence | Finding |
|---|---|---|
| 1 | PowerShell process creation | Process identified; parent was explorer.exe |
| 22 | DNS query for example.com | Query successful; QueryStatus = 0 |
| 3 | Network connection correlation | No matching connection event for the investigated PowerShell process |

### Correlation Timeline

1. **21:14:36** — Windows PowerShell process was created.
2. **21:23:14** — The same PowerShell process performed a DNS query for `example.com`.
3. **After correlation** — No matching Event ID 3 network connection was found for the PowerShell process.

## 8. Investigation Findings

- DNS query telemetry was initially unavailable because the DnsQuery rule was missing from the active Sysmon configuration.
- The configuration was updated and DNS event collection was successfully verified.
- Event ID 1 identified the PowerShell process and its parent process.
- Event ID 22 confirmed a successful DNS query for `example.com`.
- Event ID 3 contained other network activity, but those connections belonged to different processes.
- No matching network connection event was found for the investigated PowerShell process.
- The available evidence does not establish that PowerShell connected to either of the DNS response addresses.

## 9. Final Verdict

**Verdict: Benign**

The investigation was a controlled DNS-resolution test using PowerShell and the domain `example.com`.

The DNS query completed successfully, and the process was identified through Sysmon telemetry.

No matching network connection event was found for the investigated PowerShell process.

The available evidence does not indicate suspicious network activity associated with this test.

## 10. Skills Practiced

- Sysmon Event ID 22 analysis
- DNS query investigation
- Process-to-DNS correlation
- Sysmon Event ID 1 and Event ID 3 correlation
- Process GUID-based investigation
- Distinguishing related and unrelated network events
- Evidence-based incident verdicts
- Sysmon configuration troubleshooting

## 11. Evidence and Limitations

Evidence sources:

- Sysmon Event ID 1 — Process Creation
- Sysmon Event ID 22 — DNS Query
- Sysmon Event ID 3 — Network Connection
- PowerShell `Resolve-DnsName` test

Limitations:

- The absence of a matching Event ID 3 event does not prove that no network communication occurred through every possible mechanism.
- This conclusion is limited to the Sysmon events captured and available during the investigation.
- DNS resolution alone does not prove that an application connected to the returned IP addresses.

---

**Investigation Status:** Completed  
**Final Verdict:** Benign  
**Next Step:** Review, sanitize and publish the investigation report in the SOC Detection & Investigation Lab repository.
