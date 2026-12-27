# SOC Detection & Investigation Lab

A hands-on Blue Team project focused on Windows security monitoring, threat detection, log analysis, and incident investigation.

## About This Project

This project documents practical SOC analyst exercises performed in a Windows environment using Sysmon, PowerShell, Wireshark, Nmap, and Process Explorer.

The objective is to develop practical skills in security monitoring, event correlation, process investigation, network analysis, and incident documentation.

## Lab Environment

| Component | Details |
|---|---|
| OS | Windows 10 |
| Processor | Intel Core i3 |
| RAM | 8 GB |
| Monitoring | Sysmon 15.21 |
| Scripting | PowerShell |
| Network Analysis | Wireshark 4.6.7 |
| Network Scanning | Nmap 7.991 |
| Process Analysis | Process Explorer |

## Tools Used

- **Sysmon:** Windows event monitoring and telemetry.
- **PowerShell:** Event collection and investigation.
- **Wireshark:** Network packet analysis.
- **Nmap:** Network discovery and port analysis.
- **Process Explorer:** Process inspection.

## Investigations Completed

| Investigation | Topic | Sysmon Event ID |
|---|---|---|
| 001 | Process Creation | 1 |
| 002 | Network Connection Analysis | 3 |
| 003 | File Creation Monitoring | 11 |
| 004 | DNS Activity Analysis | 22|

Detailed investigation reports are available in the `investigations/` directory.

## Skills Practiced

- Windows security event analysis
- Process and parent-child relationship investigation
- Network connection analysis
- File creation monitoring
- ProcessGuid correlation
- Event timeline reconstruction
- Benign activity classification
- Incident documentation

## Project Structure

```text
SOC-Detection_investigation-Lab/
├── documentation/
├── investigations/
├── detections/
├── logs/
├── reports/
├── screenshots/
└── scripts/
```

## Learning Approach

Each investigation follows a practical workflow:

1. Understand the security event.
2. Generate or observe activity in the lab.
3. Collect relevant telemetry.
4. Investigate and correlate evidence.
5. Determine an analyst verdict.
6. Document findings and limitations.

## Future Learning Roadmap

- Windows logon monitoring
- DNS query investigation
- Registry activity monitoring
- Suspicious PowerShell detection
- Threat hunting
- Detection engineering
- SIEM investigation and query writing

## Disclaimer

This project is intended for educational purposes and authorized lab environments only.

All investigations are performed on a controlled personal lab system.

---

**Focus:** Blue Team | SOC Analysis | Detection & Investigation