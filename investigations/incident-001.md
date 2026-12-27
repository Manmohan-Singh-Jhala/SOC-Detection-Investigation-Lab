# Investigation 001: Windows Process Creation Analysis

## 1. Objective

Investigate a Windows process creation event using Sysmon Event ID 1 and examine the parent-child process relationship.

## 2. Environment

- Operating System: Windows 10
- Monitoring Tool: Sysmon 15.21
- Investigation Tool: PowerShell

## 3. Event Details

| Event ID | 1 – Process Creation |
| Process Name | notepad.exe |
| Process ID | 14136 |
| Parent Process | powershell.exe |
| Executable Path | C:\Windows\System32\notepad.exe |
| User | LAB-HOST\lab-user |

## 4. Process Relationship Analysis

**Parent Process:**
`powershell.exe`

**Child Process:**
`notepad.exe`

**Execution Context:**

Notepad was launched through a PowerShell `Start-Process` command during a controlled lab exercise.

The parent-child relationship is consistent with the expected test activity.

## 5. Investigation Steps

1. Identified the process creation event using Sysmon Event ID 1.
2. Examined the executable name and process ID.
3. Reviewed the executable path.
4. Identified the parent process.
5. Reviewed the available command-line information.
6. Evaluated the process execution context.

## 6. Findings

- Notepad executed from its expected Windows System32 location.
- PowerShell was identified as its parent process.
- The execution was part of an intentional lab exercise.
- No suspicious behavior was identified in the available evidence.

## 7. Analyst Verdict

**BENIGN – Expected lab activity.**

The observed process execution was consistent with the controlled test performed during the investigation.

## 8. Evidence

- Source: Sysmon Operational Log
- Event ID: 1
- Process: notepad.exe
- PID: 14136

## 9. Limitations

The investigation was based on the available Sysmon Event ID 1 evidence.

No malicious activity was established. The verdict applies to this controlled lab execution and should not be generalized to every PowerShell-launched Notepad process.

## 10. Skills Practiced

- Sysmon Event ID 1 analysis
- Windows process investigation
- Parent-child process relationships
- Executable path analysis
- Basic process execution triage
- Evidence-based verdict classification