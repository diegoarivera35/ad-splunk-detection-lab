@'
# Active Directory & Splunk SIEM Detection Engineering Lab

End-to-end purple-team detection engineering lab simulating Active Directory identity attacks and endpoint obfuscation from Kali Linux against a Windows domain environment, with centralized telemetry ingestion and custom SPL detection rules in **Splunk Enterprise**.

## Lab Architecture

| Host / Node | Role | Operating System | IP Address | Telemetry & Tooling |
| :--- | :--- | :--- | :--- | :--- |
| **SIEM Server** | Log Aggregation & Alerting | Windows 11 (Host) | `192.168.1.109` | Splunk Enterprise (`index=main`) |
| **DC01** | Domain Controller (`corp.local`) | Windows Server 2022 | `192.168.1.200` | Splunk Universal Forwarder, Sysmon64, Advanced Audit Policy |
| **WKSTN01** | Domain Workstation (`corp\jsmith`) | Windows 11 Enterprise | `192.168.1.201` | Splunk Universal Forwarder, Sysmon64, PowerShell Script Block Logging |
| **Kali** | Adversary Simulation | Kali Linux | `192.168.1.30` | Impacket (`GetUserSPNs.py`), NetExec (`nxc`) |

### Telemetry Pipeline (`configs/inputs.conf`)
Endpoints forward four Windows Event Log channels into Splunk (`index=main`) over TCP port `9997`:
* `WinEventLog://Security` — Kerberos ticket requests (`4769`) and network logon failures (`4625`)
* `WinEventLog://System` — Service state changes and OS events
* `WinEventLog://Microsoft-Windows-Sysmon/Operational` — XML-rendered process creation (`Event ID 1`) and network telemetry
* `WinEventLog://Microsoft-Windows-PowerShell/Operational` — Deobfuscated PowerShell Script Block logs (`Event ID 4104`)

![WKSTN01 Health](screenshots/01-wkstn01-health.jpg)
![Splunk Baseline Ingestion](screenshots/02-splunk-ingestion.png)
![Forwarder Configuration](screenshots/03-inputs-conf.png)

---

## Attack Simulations & Detection Rules

| # | Attack Technique | MITRE ATT&CK | Target | Event ID(s) | SPL Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Kerberoasting (RC4 Downgrade)** | `T1558.003` | `DC01` (`svc_sql`) | `4769` | [`detections/kerberoasting_detection.spl`](detections/kerberoasting_detection.spl) |
| 2 | **SMB Password Spraying** | `T1110.003` | `DC01` (4 accounts) | `4625` | [`detections/password_spraying_detection.spl`](detections/password_spraying_detection.spl) |
| 3 | **Encoded PowerShell Execution** | `T1059.001`, `T1027` | `WKSTN01` (`corp\jsmith`) | `4104` | [`detections/encoded_powershell_detection.spl`](detections/encoded_powershell_detection.spl) |

---

### 1. Kerberoasting — RC4 Service Ticket Request (`MITRE T1558.003`)
* **Attack Simulation:** Enumerated Service Principal Names (SPNs) from Kali Linux (`192.168.1.30`) using `impacket-GetUserSPNs` and requested a Kerberos TGS ticket for `MSSQLSvc/dc01.corp.local:1433` (`svc_sql`), extracting a `$krb5tgs$23$` hash for offline cracking.
* **Detection Logic:** Filters `EventCode=4769` on `DC01` for weak `RC4-HMAC` encryption (`Ticket_Encryption_Type="0x17"`) while excluding machine accounts (`*$`) and `krbtgt` to reduce false positives.

```spl
index=main EventCode=4769 "0x17" NOT Service_Name="*$" NOT Service_Name="krbtgt"
| table _time, host, Account_Name, Service_Name, Client_Address, Ticket_Encryption_Type, Ticket_Options, Failure_Code
