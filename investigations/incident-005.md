# Incident 005 — Encoded PowerShell Execution Analysis

## 1. Overview

| Field | Details |
|---|---|
| Incident ID | 005 |
| Investigation Date | 28 December 2026 |
| Category | PowerShell Execution Analysis |
| Severity | Informational |
| Status | Completed |
| Final Verdict | Benign — Controlled Lab Simulation |
| Data Source | Sysmon |
| Event ID | 1 — Process Creation |

## 2. Objective

The objective of this investigation was to understand how SOC analysts identify and investigate potentially suspicious PowerShell execution using Sysmon process creation telemetry.

The investigation focused on:

- Normal PowerShell execution.
- Encoded PowerShell execution.
- Parent-child process relationships.
- Command-line argument analysis.
- Base64 command decoding.
- Distinguishing suspicious indicators from confirmed malicious activity.

## 3. Lab Environment

- Operating System: Windows 10
- Telemetry Source: Sysmon
- Log Source: Microsoft-Windows-Sysmon/Operational
- Event ID: 1
- Investigation Tools: Event Viewer and PowerShell

## 4. Activity A — Normal PowerShell Execution

### Description

PowerShell was opened manually through Windows Explorer.

A harmless PowerShell command was executed to establish a baseline for normal process creation activity.

### Observed Telemetry

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Image | powershell.exe |
| Process ID | 10316 |
| Parent Image | explorer.exe |
| Parent Process ID | 7028 |
| Command Line | PowerShell executable path only |
| Integrity Level | Medium |

### Process Relationship

explorer.exe → powershell.exe

### Analysis

- PowerShell was launched by Windows Explorer.
- No encoded execution arguments were present.
- The command line contained only the PowerShell executable path.
- The process relationship was consistent with normal interactive user activity.

### Verdict

Benign — Normal PowerShell execution.

## 5. Activity B — Encoded PowerShell Execution

### Description

A controlled PowerShell execution was performed using the `-EncodedCommand` parameter.

A harmless text-output command was encoded using Base64 and executed through a child PowerShell process.

### Observed Telemetry

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Image | powershell.exe |
| Process ID | 13196 |
| Parent Image | powershell.exe |
| Parent Process ID | 11376 |
| Execution Parameter | -NoProfile |
| Encoded Execution | -EncodedCommand |
| Integrity Level | High |

### Process Relationship

powershell.exe → powershell.exe

### Observed Command-Line Pattern

`powershell.exe -NoProfile -EncodedCommand [Base64 data]`

The complete encoded value was recovered from the Sysmon XML event data.

### Analysis

The following indicators were identified:

1. **Encoded Command:** The `-EncodedCommand` parameter was present, making the command difficult to inspect directly.
2. **NoProfile:** PowerShell was started without loading the user's PowerShell profile.
3. **Parent Process:** Another PowerShell process launched the child process.
4. **Integrity Level:** The child process operated at High integrity.

These indicators warranted investigation but did not independently establish malicious activity.

## 6. Command Decoding

The encoded command was decoded using PowerShell.

### Decoding Method

```powershell
[System.Text.Encoding]::Unicode.GetString(
    [Convert]::FromBase64String($encoded)
)
```

PowerShell's EncodedCommand parameter uses Base64-encoded UTF-16LE text.

### Decoded Command

```powershell
Write-Output "SOC Lab - Encoded PowerShell Test"
```

### Decoding Result

The decoded command was a harmless text-output instruction created specifically for this lab exercise.

The command executed successfully and produced the expected output.

## 7. Comparison of Activities

| Indicator | Activity A | Activity B |
|---|---|---|
| Process | powershell.exe | powershell.exe |
| Parent Process | explorer.exe | powershell.exe |
| Encoded Command | No | Yes |
| NoProfile | No | Yes |
| Integrity | Medium | High |
| Purpose | Baseline | Controlled simulation |
| Verdict | Benign | Benign |

## 8. Investigation Findings

The investigation demonstrated that:

- Sysmon Event ID 1 provides useful process creation telemetry.
- Parent-child relationships help establish process execution context.
- The `-EncodedCommand` parameter is a useful detection indicator.
- Base64 encoding can conceal command contents from basic visual inspection.
- XML event data can be used to recover complete command-line information.
- Decoding encoded commands helps analysts understand the actual execution.
- Suspicious indicators should be investigated rather than automatically classified as malicious.

## 9. Troubleshooting Observations

During the investigation, initial PowerShell queries against the Sysmon event log returned access-related errors.

The same queries were subsequently executed using an elevated PowerShell session, allowing event retrieval.

Additionally, the encoded command initially appeared incomplete in the formatted event output. Inspecting the XML event data allowed recovery of the complete command line.

This highlighted the importance of appropriate permissions and validating event data before reaching conclusions.

## 10. Final Verdict

**Verdict: Benign — Controlled Lab Simulation**

The encoded PowerShell activity was intentionally generated for investigation and contained only a harmless text-output command.

Although the execution included indicators that can be associated with malicious PowerShell activity, the decoded command and controlled lab context established that this particular execution was benign.

No evidence of malicious activity was identified in the investigated events.

## 11. Learning Outcomes

Skills practiced:

- Windows process creation investigation.
- Sysmon Event ID 1 analysis.
- PowerShell command-line investigation.
- Parent-child process analysis.
- Encoded PowerShell identification.
- Base64 and UTF-16LE decoding.
- Event XML extraction.
- Investigation documentation and verdict determination.

---

**Project:** SOC Detection & Investigation Lab

**Investigation:** Incident 005 — Encoded PowerShell Execution Analysis