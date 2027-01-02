# Investigation 007: Windows Logon Activity & Brute-Force Detection

## 1. Investigation Overview

| Field | Details |
|---|---|
| Investigation ID | 007 |
| Title | Windows Logon Activity & Brute-Force Detection |
| Log Source | Windows Security Event Log |
| Operating System | Windows 10 |
| Tools Used | Windows Event Viewer, PowerShell |
| Event IDs | 4624, 4625, 4634 |
| Investigation Date | 02 January 2027 |
| Severity | Informational |
| Final Verdict | Benign – Controlled Lab Activity |

## 2. Investigation Objective

The objective was to investigate Windows authentication activity by examining successful and failed logon events.

The investigation focused on identifying authentication methods, understanding failure reasons, examining source information, and correlating failed and successful authentication attempts.

## 3. Events Investigated

- Event ID 4624 – Successful Logon
- Event ID 4625 – Failed Logon
- Event ID 4634 – Logoff

## 4. Investigation Methodology

### Step 1: Existing Authentication Log Review

Used PowerShell Get-WinEvent to retrieve Windows Security events related to authentication.

An existing Event ID 4625 from 18 December 2026 was identified as historical activity and was not treated as a current incident.

### Step 2: Controlled Failed Authentication

A dedicated local test account named SOC_Lab_Test was created.

A failed network authentication attempt was generated using the Windows net use command with an intentionally incorrect password.

The resulting Event ID 4625 was successfully collected.

### Step 3: Event ID 4625 Analysis

The event contained the following observations:

| Field | Observed Value |
|---|---|
| TargetUserName | SOC_Lab_Test |
| TargetDomainName | . |
| LogonType | 3 |
| Status | 0xc000006d |
| SubStatus | 0xc000006a |
| AuthenticationPackageName | NTLM |
| LogonProcessName | NtLmSsp |
| IpAddress | ::1 |
| WorkstationName | Local lab workstation |

### Step 4: Authentication Failure Analysis

The status codes were examined:

- 0xc000006d – Generic logon failure.
- 0xc000006a – Incorrect password.

The results were consistent with the intentionally incorrect password used during testing.

The LogonType value 3 indicated a network logon.

The source address ::1 represented the IPv6 loopback address, indicating local machine activity.

### Step 5: Successful Authentication Analysis

A successful authentication was subsequently generated using the correct test account password.

Event ID 4624 was identified.

The following fields were compared between Event ID 4625 and Event ID 4624:

- TargetUserName
- LogonType
- IpAddress

All three fields matched.

This was consistent with the controlled authentication activity performed during the investigation.

### Step 6: Logoff Event Review

Event ID 4634 was searched for within the recent Security event logs.

No matching event was observed within the searched time window.

The absence of this event was documented without assuming that a logoff event must have been generated.

## 5. Key Findings

1. A failed authentication event (4625) was successfully generated and collected.
2. The authentication failure was associated with an incorrect password.
3. The authentication attempt used LogonType 3 (Network).
4. The source address was ::1 (IPv6 loopback).
5. A subsequent successful authentication event (4624) was identified.
6. The account, logon type, and source address matched across both events.
7. No matching Event ID 4634 was observed in the searched time window.

## 6. Final Assessment

The observed authentication activity was consistent with the controlled lab test.

The failed authentication resulted from an intentionally incorrect password, followed by a successful authentication using the correct password.

No evidence of brute-force activity was identified in this controlled test.

**Final Verdict: Benign – Controlled Lab Activity**

## 7. Learning Outcomes

- Understanding Windows authentication event IDs.
- Identifying successful and failed logon activity.
- Understanding Windows Logon Types.
- Interpreting authentication failure status codes.
- Extracting event fields using PowerShell and XML.
- Correlating Event ID 4624 and 4625.
- Understanding the importance of source IP analysis.
- Documenting evidence and investigation conclusions.

## 8. Tools Used

- Windows Security Event Log
- PowerShell
- Get-WinEvent
- Windows net use command