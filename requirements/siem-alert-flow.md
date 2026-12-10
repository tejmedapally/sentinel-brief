# SIEM alert flow for sentinel-brief

## Data flow

```mermaid
flowchart LR
  EP["Endpoint tools<br/>Fed by laptops and cloud servers<br/>Defender for Endpoint, CrowdStrike, SentinelOne, Carbon Black<br/>WINWORD.EXE macro and LSASS dump on WKSTN-07<br/>EVT-0221, EVT-0222, EVT-0226, EVT-0227"]
  ID["Identity systems<br/>Fed by Active Directory, Entra ID, Okta<br/>AD, Entra ID, Okta, Ping Identity<br/>jdavis network logon to AUTH-SRV-01<br/>EVT-0228"]
  FW["Firewalls and flow logs<br/>Fed by perimeter, Zscaler, VPC and NSG logs<br/>Palo Alto, Fortinet, Cisco, Zscaler, GuardDuty, Azure Firewall<br/>C2 to 185.220.101.45:443 and SMB to FILE-SRV-02<br/>EVT-0223 to EVT-0225, EVT-0231"]
  CS["Cloud storage<br/>Fed by S3, Azure Blob, SharePoint, Box<br/>S3 with GuardDuty or CloudTrail, Defender for Storage, SharePoint, Box<br/>Upload to external bucket ext-drop-xf9q2<br/>EVT-0238"]
  EM["Email and collaboration<br/>Fed by Microsoft 365, Google Workspace, mail gateways<br/>Microsoft 365 Defender, Google Workspace, Proofpoint, Mimecast<br/>Spearphishing Word macro, seen on the endpoint<br/>No separate mail event in the sample"]
  EP --> SIEM
  ID --> SIEM
  FW --> SIEM
  CS --> SIEM
  EM --> SIEM
  SIEM["SIEM<br/>Microsoft Sentinel, Splunk, IBM QRadar, Google Security Operations"]
  SIEM --> NORM["Normalized events and alerts"]
  NORM --> APP["sentinel-brief"]
```

## Event logs pushed into the SIEM

| Type | Event logs pushed into the SIEM | Typical fields |
|---|---|---|
| Endpoint | Process start and stop, parent and child process, command line, file create or delete, registry change, network connection from the host, service install, scheduled task, script execution such as PowerShell, antivirus or EDR detection | Host, user, process name, parent process, command line, file path, hash, timestamp |
| Identity | Successful sign-in, failed sign-in, network logon, interactive logon, MFA challenge, password change, account lockout, group membership change, privileged role assignment, token or session issue | User, source host or IP, target host, logon type, result, timestamp |
| Network | Allowed connection, blocked connection, firewall deny, DNS query, proxy request, VPN session, flow record, threat or intrusion alert | Source IP, destination IP, port, protocol, action, bytes, timestamp |
| Cloud storage | Object upload, download, delete, permission or sharing change, bucket or container policy change, access from an unusual location, bulk read | Account, bucket or container, object, action, caller, bytes, timestamp |
| Email and collaboration | Message received, attachment opened, URL clicked, message quarantined, phishing report, file share, external share, mailbox rule change | Sender, recipient, subject, attachment, action, timestamp |

The SIEM keeps this filtered set of events and the alerts the source systems raise. In this assignment that set is represented by `siem_logs.json`.
