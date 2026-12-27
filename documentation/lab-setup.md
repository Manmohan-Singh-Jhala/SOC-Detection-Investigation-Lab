# SOC Detection & Investigation Lab – Environment Setup

## 1. Project Overview

This project is a hands-on Blue Team/SOC investigation lab designed to develop practical skills in Windows security monitoring, log analysis, process investigation, network monitoring, and incident detection.

The lab uses lightweight tools to monitor and investigate security-related activities on a Windows machine.

## 2. System Environment

| Component | Details |
|---|---|
| Operating System | Windows 10 |
| Processor | Intel Core i3 |
| RAM | 8 GB |
| Storage | SSD |
| Primary Shell | Windows PowerShell |
| Monitoring Platform | Sysmon |
| Project Location |Project root directory |

The lab is designed to work on limited hardware without requiring resource-intensive virtual machines.

## 3. Installed Security Tools

### 3.1 Sysmon

- Version: 15.21
- Purpose: Windows system activity monitoring.
- Installation directory: `C:\tools`
- Executable: `C:\tools\Sysmon64.exe`
- Log location: Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational

Sysmon is used to collect telemetry related to:

- Process creation (Event ID 1)
- Network connections (Event ID 3)
- Process termination (Event ID 5)
- File creation (Event ID 11)
- DNS queries (Event ID 22, where configured and available)

### 3.2 Wireshark

- Version: 4.6.7
- Packet capture support: Npcap
- Purpose: Network traffic inspection and packet analysis.

### 3.3 Nmap

- Version: 7.991
- Purpose: Network discovery and port scanning in authorized lab environments.

### 3.4 Process Explorer

- Purpose: Process inspection and analysis.
- Used to examine running processes, parent-child relationships, and process properties.

## 4. Sysmon Configuration

**Configuration file:**

`C:\tools\sysmon-network.xml`

**Schema version:** 4.91

The configuration enables SHA256 hashing and DNS query monitoring. Image loading monitoring is disabled.

Network connection monitoring is configured to include:

- Destination port 80
- Destination port 443

File creation monitoring is enabled using an empty exclusion rule, so file creation events are not filtered out by that rule.

The configuration is applied using:

```powershell
& "C:\tools\Sysmon64.exe" -c "C:\tools\sysmon-network.xml"
```

To inspect the active configuration:

```powershell
& "C:\tools\Sysmon64.exe" -c
```

## 5. Event Log Access

Sysmon events can be queried using PowerShell.

Example – Retrieve recent process creation events:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 10
```

Example – Retrieve recent network connection events:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 3
} -MaxEvents 10
```

## 6. Project Directory Structure

```text
SOC-Detection_investigation-Lab/
│
├── README.md
│
├── detections/
│
├── documentation/
│   └── lab-setup.md
│
├── investigations/
│   ├── incident-001.md
│   ├── incident-002.md
│   └── incident-003.md
│
├── logs/
│
├── reports/
│
├── screenshots/
│
└── scripts/
```

## 7. Lab Objectives

The primary objectives of this lab are:

1. Understand Windows security telemetry.
2. Investigate process creation and execution.
3. Analyze network connections.
4. Monitor file creation activity.
5. Correlate events using ProcessGuid and ProcessId.
6. Reconstruct event timelines.
7. Identify benign and suspicious activities.
8. Document investigation findings professionally.

## 8. Evidence and Documentation Policy

Each practical investigation should include:

- Investigation objective.
- Relevant event IDs.
- Actual event evidence.
- Process and network details where applicable.
- Investigation findings.
- Analyst verdict.
- Screenshots of important practical steps.
- Limitations and observations.

Sensitive information must be sanitized before publishing project material on GitHub.

## 9. Current Project Status

The lab environment has been established and Sysmon monitoring is operational.

Completed investigation topics include:

- Investigation 001: Process Creation – Event ID 1
- Investigation 002: Network Connection Analysis – Event ID 3
- Investigation 003: File Creation Monitoring – Event ID 11

Further investigations and detection exercises will expand this project.

---

**Project:** SOC Detection & Investigation Lab
**Focus:** Blue Team / Security Operations Center
**Environment:** Windows 10 + Sysmon