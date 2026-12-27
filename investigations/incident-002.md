# Investigation 002: Network Connection Analysis

## 1. Objective

Investigate a Windows network connection event using Sysmon Event ID 3 and identify the process responsible for initiating the connection.

## 2. Environment

- Operating System: Windows 10
- Monitoring Tool: Sysmon 15.21
- Investigation Tool: PowerShell

## 3. Original Event Details

| Event ID | 3 – Network Connection |
| Process ID | 3856 |
| User | pc |
| Protocol | TCP |
| Source Port | 19559 |
| Destination Port | 443 |
| Source IP | [REDACTED IPv6]|
| Destination IP | [REDACTED IPv6] |
| Destination Hostname | Not available |
| Process Image | Not independently verified |

**Evidence note:** The details above are preserved from the original investigation record. The original Sysmon Event ID 3 record was not available during retrospective verification.

## 4. Investigation Performed

1. Identified a network connection event using Sysmon Event ID 3.
2. Examined the recorded protocol.
3. Reviewed the source and destination IP addresses.
4. Identified the destination port.
5. Examined the available user context.
6. Attempted to retrieve the original event for further process attribution.

## 5. Findings

- The original record described a TCP connection.
- The destination port was 443.
- The recorded user was `LAB-HOST\lab-user`.
- The original process image and complete execution context could not be independently revalidated.
- Current Sysmon Event ID 3 collection was verified separately, but newer events were not substituted for the original event.

## 6. Analyst Verdict

**BENIGN – Original lab activity was recorded as benign.**

However, this verdict is retained from the original investigation and cannot be independently reconfirmed because the original event evidence is no longer available.

## 7. Evidence and Limitations

- Original evidence source: Sysmon Operational Log, Event ID 3.
- Original PID: 3856.
- Retrospective verification: Original event not found in the currently retained records.
- Process image, command line, and full connection context remain unverified.

The investigation therefore has limited evidence for independent retrospective validation.

## 8. Skills Practiced

- Sysmon Event ID 3 analysis
- Network connection investigation
- TCP and port analysis
- Source and destination IP examination
- Process attribution concepts
- Evidence preservation
- Investigation limitations and uncertainty documentation