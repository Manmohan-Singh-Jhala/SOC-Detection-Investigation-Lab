# Investigation 006: Windows Process Execution & Suspicious Parent-Child Analysis

## 1. Investigation Overview

| Field | Details |
|---|---|
| Investigation ID | 006 |
| Title | Windows Process Execution & Suspicious Parent-Child Analysis |
| Log Source | Microsoft Sysmon |
| Event IDs | 1 |
| Platform | Windows 10 (Exact build requires verification) |
| Tools | Sysmon, PowerShell (Get-WinEvent) |
| Investigation Date | 30 December 2026 |
| Severity | Informational |
| Final Verdict | Benign (Based on Reviewed Telemetry) |

## 2. Objective

The objective of this investigation was to inspect Windows process creation telemetry using Sysmon Event ID 1 and evaluate parent-child process relationships to distinguish legitimate Windows and third-party application behavior from potentially suspicious execution chains.

The investigation focused on:

- Extracting the 10 most recent Sysmon Event ID 1 process creation events using PowerShell.
- Identifying parent processes (ParentImage) and spawned child processes (Image).
- Inspecting command-line arguments (CommandLine and ParentCommandLine), working directories, and SHA256 file hashes.
- Reviewing user accounts and integrity levels (Low, Medium, System).
- Evaluating parent-child process relationships for unusual execution patterns.

## 3. Telemetry Collection Setup

The following PowerShell query was used to retrieve recent process creation events from the Sysmon operational channel:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 10 | Format-List TimeCreated, Id, Message
```

The query returned 10 process creation events recorded between 21:07:00 and 21:07:48 local time (15:37:00 to 15:37:48 UTC).

The collected telemetry was reviewed to identify process execution chains, command-line arguments, execution context, and relationships between parent and child processes.

## 4. Event ID 1 — Third-Party Application Parent-Child Chain (Adobe Acrobat)

**Purpose:** Evaluate a third-party application spawning a child executable from its installation directory.

### Observed Event Details

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Child Process (Image) | C:\Program Files\Adobe\Acrobat DC\Acrobat\RDCNotificationClient\FullTrustNotifier.exe |
| Child Process ID | 11980 |
| Child Process GUID | {033d027f-254c-6b35-fb01-000000006901} |
| Process Creation Time | 30-12-2026 21:07:48 |
| UTC Time | 2026-12-30 15:37:48.978 |
| Child Command Line | "C:\Program Files\Adobe\Acrobat DC\Acrobat\RDCNotificationClient\FullTrustNotifier.exe" GetChannelUri |
| Child Integrity Level | Low |
| Child Hash (SHA256) | F72AE9E2704E97D9C31B3128003296AE46B20ACDDA49BF2E85D5B6799085BB4F |
| Parent Process (ParentImage) | C:\Program Files\Adobe\Acrobat DC\Acrobat\AdobeCollabSync.exe |
| Parent Process ID | 6816 |
| Parent Process GUID | {033d027f-21c5-6b35-de00-000000006901} |
| Parent Command Line | "C:\Program Files\Adobe\Acrobat DC\Acrobat\AdobeCollabSync.exe" --type=collab-renderer --proc=1772 |
| User / Parent User | Standard User |

### Analysis

Sysmon Event ID 1 recorded AdobeCollabSync.exe (PID 6816) spawning FullTrustNotifier.exe (PID 11980) with the argument GetChannelUri.

Both binaries were located within the Adobe Acrobat DC installation directory under C:\Program Files\.

The child process executed under a standard user context with Low integrity level, indicating restricted execution privileges.

The parent-child relationship, execution path, and command-line argument were consistent with expected Adobe Acrobat application activity.

**Observation:** This process chain was assessed as benign based on the available telemetry. Digital signature verification was not independently documented in this investigation.

## 5. Event ID 1 — Windows System & Scheduled Task Parent-Child Chains

**Purpose:** Analyze Windows service host (svchost.exe) and updater-related process execution patterns.

### Representative Event Details

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Child Process (Image) | C:\Windows\System32\UsoClient.exe |
| Child Process ID | 10508 |
| Child Process GUID | {033d027f-252a-6b35-f501-000000006901} |
| Process Creation Time | 30-12-2026 21:07:14 |
| UTC Time | 2026-12-30 15:37:14.090 |
| Child Command Line | "C:\Windows\system32\usoclient.exe" StartWork |
| Child Integrity Level | System |
| Child Hash (SHA256) | 0CDC918254F96AA0D2B614B7647CB55EE9E2E9ED4361E3EC99698C0506212A4D |
| Parent Process (ParentImage) | C:\Windows\System32\svchost.exe |
| Parent Process ID | 1784 |
| Parent Process GUID | {033d027f-21a4-6b35-2800-000000006901} |
| Parent Command Line | C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule |
| User / Parent User | NT AUTHORITY\SYSTEM |

### Analysis

Multiple child processes were spawned by svchost.exe running the Windows Task Scheduler service (-k netsvcs -p -s Schedule, PID 1784).

These included:

- UsoClient.exe
- taskhostw.exe
- ClipESUConsumer.exe
- AppHostRegistrationVerifier.exe (two instances)

Additionally, MicrosoftEdgeUpdate.exe (PID 4780) spawned another MicrosoftEdgeUpdate.exe instance (PID 3908) using a /ping argument containing a Base64-encoded XML telemetry parameter.

The updater-related execution pattern appeared consistent with routine browser update activity. However, the encoded parameter was not independently decoded and validated during this investigation.

Although UsoClient.exe and other Windows utilities can be abused in malicious execution chains, their presence alone does not establish malicious activity.

**Observation:** The reviewed Windows service and updater-related process relationships were consistent with routine operating system maintenance and application update activity. AppHostRegistrationVerifier.exe executions under a standard user context require additional contextual validation before being treated as fully confirmed benign.

## 6. Complete Event Summary Table (All 10 Captured Events)

**Purpose:** Document all parent-child process relationships captured in the investigation batch.

| Time (Local) | Parent Process (PID) | Child Process (PID) | User | Integrity | Assessment |
|---|---|---|---|---|---|
| 21:07:00 | MicrosoftEdgeUpdate.exe (4780) | MicrosoftEdgeUpdate.exe (3908) | SYSTEM | System | Likely Benign – updater activity |
| 21:07:09 | svchost.exe (460) | dllhost.exe (2132) | Standard User | Medium | Likely Benign – DCOM activity |
| 21:07:14 | svchost.exe (1784) | taskhostw.exe (6800) | SYSTEM | System | Benign – scheduled task activity |
| 21:07:14 | svchost.exe (1784) | UsoClient.exe (10508) | SYSTEM | System | Benign – Windows Update activity |
| 21:07:14 | svchost.exe (460) | MoUsoCoreWorker.exe (11604) | SYSTEM | System | Likely Benign – update worker |
| 21:07:14 | services.exe (888) | svchost.exe (1604) | SYSTEM | System | Benign – Windows service startup |
| 21:07:19 | svchost.exe (1784) | ClipESUConsumer.exe (8096) | SYSTEM | System | Likely Benign – Windows maintenance |
| 21:07:44 | svchost.exe (1784) | AppHostRegistrationVerifier.exe (3904) | Standard User | Medium | Likely Benign – further validation recommended |
| 21:07:45 | svchost.exe (1784) | AppHostRegistrationVerifier.exe (8984) | Standard User | Medium | Likely Benign – further validation recommended |
| 21:07:48 | AdobeCollabSync.exe (6816) | FullTrustNotifier.exe (11980) | Standard User | Low | Benign – Adobe application activity |

## 7. Event Correlation Summary

| Parent Process | Parent PID / GUID | Spawned Child Processes | Finding |
|---|---|---|---|
| svchost.exe (Schedule) | 1784 / {033d027f-21a4-6b35-2800-000000006901} | taskhostw.exe, UsoClient.exe, ClipESUConsumer.exe, AppHostRegistrationVerifier.exe (x2) | Consistent with Task Scheduler activity |
| svchost.exe (DcomLaunch) | 460 / {033d027f-21a3-6b35-0d00-000000006901} | dllhost.exe, MoUsoCoreWorker.exe | Consistent with DCOM activation and update activity |
| services.exe | 888 / {033d027f-21a3-6b35-0a00-000000006901} | svchost.exe (WaaSMedicSvc) | Consistent with Windows service startup |
| MicrosoftEdgeUpdate.exe | 4780 / {033d027f-251a-6b35-f101-000000006901} | MicrosoftEdgeUpdate.exe (3908) | Likely legitimate browser updater activity |
| AdobeCollabSync.exe | 6816 / {033d027f-21c5-6b35-de00-000000006901} | FullTrustNotifier.exe (11980) | Consistent with Adobe Acrobat activity |

### Execution Timeline

1. **21:07:00** — MicrosoftEdgeUpdate.exe (PID 4780) spawned a child updater process (PID 3908) with a /ping argument.
2. **21:07:09** — svchost.exe (DcomLaunch, PID 460) launched dllhost.exe (PID 2132) under a standard user context.
3. **21:07:14–21:07:19** — svchost.exe (Schedule, PID 1784) and services.exe (PID 888) initiated Windows maintenance and update-related processes.
4. **21:07:44–21:07:45** — svchost.exe (Schedule, PID 1784) executed two instances of AppHostRegistrationVerifier.exe.
5. **21:07:48** — AdobeCollabSync.exe (PID 6816) spawned FullTrustNotifier.exe (PID 11980) with Low integrity.

## 8. Investigation Findings

- All 10 captured Sysmon Event ID 1 entries showed process execution patterns generally consistent with normal Windows operating system and installed application activity.
- Grouping events by ParentProcessGuid showed that five child processes originated from a single Task Scheduler svchost.exe instance (PID 1784).
- No clearly suspicious parent-child relationships, such as Office applications or browsers spawning unexpected scripting interpreters or system utilities, were identified in this dataset.
- The observed executable paths were consistent with expected Windows and third-party application installation locations.
- The Microsoft Edge updater included an encoded telemetry parameter. Its contents were not independently decoded, so its benign nature was not conclusively established.
- AppHostRegistrationVerifier.exe executions under a standard user context were identified as requiring additional contextual validation.

## 9. Final Verdict

**Verdict: Benign (Based on Reviewed Telemetry)**

The investigation reviewed 10 Sysmon Event ID 1 process creation records collected from a Windows 10 lab workstation.

The observed parent-child process relationships were generally consistent with routine Windows background services, scheduled maintenance, and installed application activity.

No clearly suspicious process execution patterns were identified in the reviewed dataset.

However, the assessment was limited to the available process creation telemetry. Encoded updater parameters and certain user-context service-related executions were not independently validated.

No conclusion about the absence of all malicious activity, process injection, or privilege escalation can be established from Event ID 1 telemetry alone.

## 10. Skills Practiced

- Sysmon Event ID 1 (Process Creation) log retrieval using PowerShell Get-WinEvent.
- Parent-child process relationship mapping (Image vs. ParentImage).
- ProcessGuid and ParentProcessGuid correlation.
- Command-line triage and identification of encoded parameters.
- Integrity level analysis (Low, Medium, System).
- User-context analysis.
- Windows process execution baseline development.
- Distinguishing normal application activity from potentially suspicious execution patterns.
- Documenting findings and limitations based on available evidence.

## 11. Evidence and Limitations

### Evidence Sources

- Sysmon Event ID 1 — Process Creation (Microsoft-Windows-Sysmon/Operational).
- PowerShell Get-WinEvent query output using -MaxEvents 10.
- Process execution details, parent-child relationships, command lines, integrity levels, and available SHA256 hashes.

### Limitations

1. **Limited Event Dataset:** The investigation examined only the 10 most recent process creation events. Earlier process activity was outside the scope.
2. **PID Reuse:** Process IDs can be reused by Windows. ProcessGuid and ParentProcessGuid were used for process correlation.
3. **Limited Telemetry:** Additional Sysmon events such as Event ID 3 (Network Connection), Event ID 11 (File Creation), and other security telemetry were not correlated.
4. **Signature Validation:** Digital signatures were not independently verified as part of this investigation.
5. **Encoded Parameters:** The Base64-encoded updater telemetry parameter was not independently decoded and validated.
6. **Process Injection:** Process injection detection was outside the scope of this Event ID 1 investigation.
7. **Privilege Escalation:** A complete privilege escalation assessment would require additional security telemetry and contextual investigation.
8. **Service Context:** AppHostRegistrationVerifier.exe executions require further validation of their service context and associated logon information.

## 12. Recommendations

- Correlate suspicious process executions with Sysmon Event ID 3 and Event ID 11.
- Verify executable digital signatures and publisher information when investigating unfamiliar binaries.
- Decode and inspect suspicious encoded command-line parameters before classifying them as benign or malicious.
- Review service context, LogonId, and process execution details when a service-hosted process runs under an unexpected user context.
- Monitor unusual parent-child process relationships, especially scripting interpreters launched by unexpected applications.
- Establish a baseline of normal Windows process activity to improve future detection and reduce false positives.

## 13. Conclusion

This investigation demonstrated how Sysmon Event ID 1 can be used to examine Windows process execution behavior and reconstruct parent-child relationships.

By reviewing process paths, command-line arguments, integrity levels, process GUIDs, and execution context, the investigation established a baseline of observed Windows and third-party application activity.

The findings were assessed as benign based on the available telemetry, while documenting areas requiring additional validation.

This investigation strengthened practical skills in Windows process analysis, event correlation, command-line triage, and evidence-based SOC investigation.