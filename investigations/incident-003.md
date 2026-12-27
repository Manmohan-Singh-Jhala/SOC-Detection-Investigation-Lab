# Investigation 003: File Creation Monitoring and Process Attribution

## 1. Objective

Investigate file creation activity using Sysmon Event ID 11 and identify the process responsible for creating the file.

## 2. Environment

| Operating System | Windows 10 |
| Monitoring Tool | Sysmon 15.21 |
| Investigation Tool | PowerShell |
| Activity | Controlled file creation |

## 3. Event ID 11 - File Creation

| Event ID | 11 |
| Process Name | powershell.exe |
| Process ID | 13464 |
| Target File | SOC_Lab_Test_Final.txt |
| File Location | C:\Users\lab-user\AppData\Local\Temp\ |
| User | LAB-HOST\lab-user |
| Time | 27-12-2026 09:35:59 |

## 4. Event ID 1 - Process Creation

| Event ID | 1 |
| Process Name | powershell.exe |
| Process ID | 13464 |
| Parent Process | explorer.exe |
| Parent Process ID | 7984 |
| Time | 27-12-2026 09:19:50 |

## 5. Process Relationship Analysis

The process execution chain was:


explorer.exe (Parent)
       |
       v
powershell.exe (PID 13464)
       |
       v
SOC_Lab_Test_Final.txt


PowerShell was started by Windows Explorer.

The same PowerShell process subsequently created the test file in the user's Temp directory.

## 6. Event Correlation

The Event ID 1 and Event ID 11 records shared the same ProcessGuid:

`{[REDACTED PROCESS GUID]}`

This correlation establishes that both events were associated with the same PowerShell process instance.

The matching PID was 13464.

## 7. Timeline Reconstruction


| 09:19:50 | PowerShell process started by explorer.exe |
| 09:35:59 | PowerShell created SOC_Lab_Test_Final.txt |
| 09:35:59 | Sysmon recorded Event ID 11 |

### Timeline Analysis

There was approximately a 16-minute gap between process creation and file creation.

This does not independently indicate suspicious activity. The process remained available and performed the file creation later.

The available events establish the process start and file creation times, but do not reconstruct every command executed during the interval.

## 8. Investigation Findings

- PowerShell was the process responsible for file creation.
- The file was created in the user's Temp directory.
- Explorer was identified as the parent process of PowerShell.
- ProcessGuid correlation connected the process creation and file creation events.
- The activity was intentionally generated as part of the controlled lab exercise.

## 9. Analyst Verdict

**BENIGN - Expected lab activity.**

The observed file creation matched the intentional test performed during the investigation.

## 10. Evidence Sources

- Sysmon Event ID 1 - Process Creation
- Sysmon Event ID 11 - File Creation
- PowerShell event queries

## 11. Skills Practiced

- Sysmon Event ID 11 analysis
- File creation monitoring
- Process attribution
- ProcessGuid correlation
- Parent-child process investigation
- Timeline reconstruction
- Evidence-based verdict classification

## 12. Limitations

The investigation focused on the controlled file creation activity.

The available records establish the responsible process but do not establish every action performed during the process lifetime.

This verdict applies to the observed lab activity only.

---

**Project:** SOC Detection & Investigation Lab
**Investigation:** 003
**Category:** Windows Endpoint Monitoring