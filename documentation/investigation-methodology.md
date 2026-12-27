# SOC Investigation Methodology

## 1. Purpose

This document defines the standard investigation workflow followed in the SOC Detection & Investigation Lab.

The objective is to investigate security events systematically, correlate available evidence, identify suspicious behavior, and document findings accurately.

## 2. Investigation Workflow

### Step 1: Alert and Event Identification

- Identify the relevant security event.
- Determine the event source and Event ID.
- Record the event timestamp.
- Understand what activity triggered the investigation.

### Step 2: Initial Triage

Collect basic information:

- Process name
- Process ID (PID)
- User account
- Executable path
- Command-line arguments
- Parent process

Determine whether the activity is expected or requires further investigation.

### Step 3: Evidence Collection

Collect relevant telemetry from available sources:

- Sysmon Operational logs
- Windows Event Logs
- PowerShell command output
- Network connection records
- Process information

Preserve original timestamps and relevant event details.

### Step 4: Process Investigation

Examine:

- Process executable path
- Parent-child process relationship
- Process command line
- User context
- ProcessGuid

Look for unusual execution chains and unexpected process behavior.

### Step 5: Event Correlation

Correlate related events using:

- ProcessGuid
- ProcessId
- ParentProcessGuid
- Timestamps
- User account
- File paths and network details

ProcessGuid is particularly useful for identifying events associated with the same process instance.

### Step 6: Timeline Reconstruction

Arrange relevant events chronologically.

Record:

- Process start time
- Network activity
- File creation or modification
- Other relevant system activities

Distinguish verified events from assumptions.

### Step 7: Analyst Verdict

Classify the observed activity based on available evidence.

Possible verdicts:

- **Benign:** Activity is consistent with expected behavior.
- **Suspicious:** Activity has unusual characteristics requiring further investigation.
- **Malicious:** Sufficient evidence supports malicious activity.
- **Inconclusive:** Available evidence is insufficient to determine the nature of the activity.

Do not label activity malicious solely because it uses a particular tool or command.

### Step 8: Documentation

Every investigation report should contain:

1. Investigation title and objective.
2. Event details.
3. Evidence collected.
4. Investigation steps.
5. Correlation and timeline.
6. Findings.
7. Analyst verdict.
8. Limitations.

## 3. Tools Used

| Tool | Investigation Purpose |
|---|---|
| Sysmon | Windows telemetry collection |
| PowerShell | Event log querying |
| Event Viewer | Windows event inspection |
| Process Explorer | Process investigation |
| Wireshark | Network traffic analysis |
| Nmap | Authorized network discovery |

## 4. Evidence Handling

- Preserve relevant event details.
- Capture screenshots during practical exercises.
- Store investigation reports in the `investigations/` directory.
- Store sanitized sample logs in the `logs/` directory.
- Never publish sensitive personal or system information.
- Clearly mention missing or unavailable evidence.

## 5. Investigation Principles

1. Follow evidence rather than assumptions.
2. Correlate multiple telemetry sources when possible.
3. Consider the complete process execution context.
4. Reconstruct timelines before reaching conclusions.
5. Record investigation limitations honestly.
6. Use authorized lab environments for testing.

## 6. Project Application

This methodology is applied throughout the SOC Detection & Investigation Lab to investigate Windows process creation, network connections, file activity, and future security events.

---

**Project:** SOC Detection & Investigation Lab
**Focus:** Blue Team / SOC Operations