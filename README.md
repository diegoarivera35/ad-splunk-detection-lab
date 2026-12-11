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
```

![Kerberoasting Execution on Kali](screenshots/04-kerberoasting-kali.jpg)
![Splunk Kerberoasting Report](screenshots/05-splunk-kerberoasting-report.png)

---

### 2. SMB Password Spraying (`MITRE T1110.003`)
* **Attack Simulation:** Executed a single-password spray (`Spring2026!`) across four domain accounts (`Administrator`, `jsmith`, `svc_sql`, `guest`) over SMB against `DC01` using NetExec (`nxc smb`) to avoid triggering account lockouts.
* **Telemetry Engineering Note:** Default Windows Server 2022 audit policy suppressed failed network logons; enabled Failure auditing via `auditpol /set /subcategory:"Logon" /success:enable /failure:enable` on `DC01` to restore `EventCode=4625` visibility.
* **Detection Logic:** Groups network logons (`Logon_Type=3`) into 5-minute windows (`bin _time span=5m`) and alerts when a single source IP generates failed logons across 3 or more distinct user accounts (`unique_accounts >= 3`).

```spl
index=main EventCode=4625 Logon_Type=3
| eval Target_Account=coalesce(mvindex(Account_Name, 1), Account_Name)
| where Target_Account!="-"
| bin _time span=5m
| stats count as failed_attempts, dc(Target_Account) as unique_accounts, values(Target_Account) as targeted_users, values(Sub_Status) as sub_statuses by _time, host, Source_Network_Address
| where unique_accounts >= 3
```

![SMB Password Spray on Kali](screenshots/06-password-spray-kali.png)
![Splunk Password Spraying Report](screenshots/07-splunk-password-spray-report.png)

---

### 3. Obfuscated PowerShell Execution (`MITRE T1059.001` / `T1027`)
* **Attack Simulation:** Encoded a domain discovery command (`whoami; hostname; net user /domain`) into UTF-16LE Base64 and executed it on `WKSTN01` using `powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand`.
* **Detection Logic:** Leverages PowerShell Script Block Logging (`EventCode=4104`), which captures and automatically deobfuscates encoded payloads at runtime inside the Windows PowerShell Operational log channel.

```spl
index=main host=WKSTN01 EventCode=4104 ("whoami" OR "net user")
| eval Deobfuscated_Payload=coalesce(ScriptBlockText, Message)
| table _time, host, EventCode, Deobfuscated_Payload
```

![Encoded PowerShell on WKSTN01](screenshots/08-encoded-powershell-wkstn01.png)
![Splunk Encoded PowerShell Report](screenshots/09-splunk-encoded-powershell-report.png)

---

## Repository Structure

```text
ad-splunk-detection-lab/
├── README.md
├── configs/
│   └── inputs.conf
├── detections/
│   ├── kerberoasting_detection.spl
│   ├── password_spraying_detection.spl
│   └── encoded_powershell_detection.spl
└── screenshots/
    ├── 01-wkstn01-health.jpg
    ├── 02-splunk-ingestion.png
    ├── 03-inputs-conf.png
    ├── 04-kerberoasting-kali.jpg
    ├── 05-splunk-kerberoasting-report.png
    ├── 06-password-spray-kali.png
    ├── 07-splunk-password-spray-report.png
    ├── 08-encoded-powershell-wkstn01.png
    └── 09-splunk-encoded-powershell-report.png
```
