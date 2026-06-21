# Cybersecurity Adversary Emulation & Detection Lab

## Objective

This lab demonstrates a controlled red-team and blue-team workflow. Different Windows attack techniques were emulated on a Windows Server using Atomic Red Team. Sysmon recorded the endpoint activity, Splunk Universal Forwarder transferred the logs, and Splunk Enterprise was used to search and analyze the evidence.

The main objective was to understand how common adversary techniques appear in endpoint logs and how defenders can identify them using process names, command lines, registry activity, memory access, parent processes, and event timestamps.

## Lab Environment

| System | OS and Software | VM Configuration | Purpose |
|---|---|---|---|
| SIEM Server | Kali Linux and Splunk Enterprise `10.4.0` | 2 CPU, 4 GB RAM, 100 GB disk, NAT | Receives, searches, and analyzes security logs |
| Target System | Windows Server 2019, Sysmon, Splunk Universal Forwarder, Atomic Red Team | 4 CPU, 8 GB RAM, 80 GB disk, NAT | Executes attack simulations and generates telemetry |

### Network Architecture

The Windows Server acts as the victim and telemetry source. Sysmon records endpoint events, while the Universal Forwarder sends them to the Splunk server on Kali Linux through port `9997`. Splunk Web is accessed through port `8000`.

![Lab network topology](screenshots/01-lab-topology.png)

### Kali Linux VM Configuration

Kali Linux hosts the Splunk Enterprise indexer and web interface used for detection and investigation.

![Kali Linux VM configuration](screenshots/kali-config.png)

### Windows Server VM Configuration

Windows Server 2019 is the monitored target where Sysmon, the Splunk Universal Forwarder, and Atomic Red Team are installed.

![Windows Server VM configuration](screenshots/windows-config.png)

## Splunk and Endpoint Setup

### Splunk Enterprise Access

Splunk Enterprise was started on Kali Linux and accessed through `http://akash:8000`. The login page confirms that the web service was available.

![Splunk Enterprise login page](screenshots/splunk-login.png)

After authentication, the Splunk dashboard provided access to Search & Reporting, data management, applications, and administrative settings.

![Splunk Enterprise dashboard](screenshots/splunk-dashboard.png)

### Sysmon and Universal Forwarder

Sysmon was used to collect detailed Windows activity such as process creation, process access, file creation, image loading, and registry changes. The Universal Forwarder transported these events to Splunk. The following output confirms that both services were running.

![Sysmon and Splunk Forwarder services](screenshots/02-splunk-sysmon-status.png)

The forwarded Sysmon events were successfully received by Splunk. A search against the Sysmon Operational source returned `519` events from the Windows host, confirming end-to-end log collection.

![Sysmon events received in Splunk](screenshots/Screenshot%202026-06-21%20231719.png)

### Atomic Red Team Verification

The Atomic Red Team atomics directory was verified at `C:\AtomicRedTeam\atomics`. These tests provide repeatable simulations mapped to MITRE ATT&CK techniques.

![Atomic Red Team installation verification](screenshots/03-atomic-red-team-ready.png)

## Attack Simulation and Detection

### 1. T1053.005 — Scheduled Task

This persistence technique creates or modifies a scheduled task so that a command can run automatically. A hidden PowerShell-based task was simulated. Splunk captured related `schtasks.exe` and task activity, including the execution time, process path, and command information.

![Scheduled Task detection in Splunk](screenshots/05-detection-t1053-005.png)

### 2. T1218.005 — MSHTA

MSHTA is a trusted Windows utility that can execute HTML Application or script content. The simulation executed `mshta.exe` with JavaScript content. Sysmon recorded the process, and Splunk identified events containing the MSHTA image and ATT&CK technique information.

![MSHTA detection in Splunk](screenshots/06-detection-t1218-005.png)

### 3. T1003.001 — LSASS Memory

Attackers may attempt to dump the memory of `lsass.exe` to obtain credentials. The Atomic test attempted to use ProcDump; although the executable dependency produced an error during execution, the attempted command and related `lsass.exe` telemetry were still captured in Splunk. This demonstrates that unsuccessful or interrupted attacks can also leave useful evidence.

![LSASS access evidence in Splunk](screenshots/07-detection-t1003-001.png)

### 4. T1059.001 — PowerShell

PowerShell can be abused to download or execute remote content. The simulation used `Invoke-WebRequest` to retrieve a file from a web address. Sysmon Event ID `1` recorded `powershell.exe` and its complete command line, allowing Splunk to detect the download behavior.

![PowerShell download detection in Splunk](screenshots/08-detection-t1059-001.png)

### 5. T1112 — Registry Modification

Registry modification is commonly used to change system behavior, weaken security settings, or establish persistence. A test registry value was created with `reg.exe`. Splunk returned the corresponding process and registry-related telemetry, showing the responsible process and target activity.

![Registry modification detection in Splunk](screenshots/09-detection-t1112.png)

## Findings

The lab successfully demonstrated the complete monitoring pipeline:

1. Atomic Red Team or controlled commands generated attack-like activity.
2. Sysmon recorded detailed events on Windows Server 2019.
3. Splunk Universal Forwarder sent the telemetry to Kali Linux.
4. Splunk searches identified evidence for all five MITRE ATT&CK techniques.

The most useful investigation fields were the event time, host, user, process image, command line, parent process, target object, and Sysmon event ID. The exercise also showed that failed attack attempts may remain detectable and should not be ignored during incident investigation.

> **Safety:** All activities were performed only inside an isolated academic virtual lab.
