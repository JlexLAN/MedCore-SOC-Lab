# MedCore Network and SOC Lab

A segmented network and security operations lab for a fictional healthcare organisation, MedCore Health Group. It runs on VMware Workstation: a pfSense firewall splits the network into three zones, a Windows Server 2022 domain controller runs Active Directory and Group Policy, and a Wazuh SIEM collects Windows Security, Sysmon and pfSense firewall logs. A Kali Linux VM on the guest network plays the attacker, and I wrote custom Wazuh decoders and rules until every test was both blocked and detected.

![MedCore network architecture](images/architecture/network-architecture.jpg)

## What's in the lab

- **Segmentation:** pfSense with LAN, server/SOC and guest/test zones on separate VMware networks, and a zone-to-zone firewall policy
- **Identity:** Active Directory domain `medcore.internal` with its own OU tree, department test users, security groups and eight GPOs (password and lockout policy, USB, software restriction, RDP, local admin control, Windows Update, logon script)
- **SIEM:** Wazuh 4.14 all-in-one on Ubuntu Server, with agents on the domain controller and the workstation
- **Endpoint telemetry:** Sysmon on both Windows machines, forwarded through the Wazuh agent
- **Network telemetry:** pfSense firewall logs forwarded over syslog with a custom decoder
- **Custom detections:** ten rules covering PowerShell abuse, brute force, port scanning and reconnaissance from the guest network, including four correlation rules
- **Attack simulation:** nmap and netcat from Kali against the domain controller and workstation, with every result checked in the SIEM
- **Triage:** saved Discover searches for each detection area

## Architecture

| Zone | VMware network | Subnet | Hosts |
| --- | --- | --- | --- |
| Internet | VMnet8 (NAT) | VMware NAT | pfSense WAN |
| Zone 1: LAN / workstations | VMnet2 | 10.0.10.0/24 | DC1 (10.0.10.10), CLIENT01 (10.0.10.50) |
| Zone 2: internal services / SOC | VMnet3 | 10.0.20.0/24 | WAZUH01 (10.0.20.10) |
| Zone 3: guest / security testing | VMnet4 | 10.0.30.0/24 | Kali (10.0.30.100) |

pfSense is the gateway (.1) on every internal subnet. All addresses are private lab ranges inside VMware and don't relate to any real network.

| From | To | Policy |
| --- | --- | --- |
| LAN | SERVER | Wazuh only: 443 dashboard, 1514/1515 agents, 55000 API |
| SERVER | LAN | Management only |
| LAN, SERVER | WAN | Allow (servers: updates and NTP) |
| GUEST/TEST | LAN | Block and log |
| GUEST/TEST | SERVER | Block |
| GUEST/TEST | WAN | Allow |

The editable diagram is in [`diagrams/medcore-network-architecture.drawio`](diagrams/medcore-network-architecture.drawio) (open it at [app.diagrams.net](https://app.diagrams.net)). My [original plan](images/architecture/original-plan.jpg) had more VMs; I cut it down to the machines needed to prove the SOC pipeline end to end.

## Log pipeline

```
CLIENT01 ─┐  Windows Security + Sysmon
          ├── Wazuh agent ── TCP 1514 ──┐
DC1 ──────┘                             │
                                        ├──► WAZUH01  decoders ► rules ► alerts ► Discover
pfSense ── filterlog over syslog ───────┘    (manager, indexer, dashboard)
           UDP 514, RFC 5424
```

## Detections

| Rule | Level | Detects |
| --- | --- | --- |
| 100101 | 6 | Sysmon network connection (Event 3) |
| 100102 | 8 | PowerShell launched with `-NoProfile` / `-ExecutionPolicy Bypass` |
| 100103 | 7 | Interactive failed logon (4625, logon type 2) |
| 100104 | 10 | Five interactive failed logons in 2 minutes (brute force) |
| 100110 | 5 | Windows Filtering Platform drop (5152 / 5157) |
| 100111 | 10 | Eight WFP drops in 60 seconds (port scan) |
| 100120 | 5 | Decoded pfSense TCP event |
| 100121 | 10 | pfSense blocked a Guest/Test device |
| 100122 | 10 | Guest/Test device tried a sensitive service (SMB, RPC, RDP, WinRM) |
| 100123 | 12 | Repeated sensitive-service attempts from one Guest/Test source (reconnaissance) |

How each rule was built and tested: [`docs/detections.md`](docs/detections.md). Rule and decoder files: [`configs/wazuh/`](configs/wazuh).

## Proof it works

A scan of the domain controller's sensitive ports from the guest network is dropped by pfSense, decoded by Wazuh, flagged per port by 100122 and correlated into a reconnaissance alert by 100123:

![Rules 100122 and 100123 in Discover](images/detections/100122-100123-correlation-alerts.jpg)

Five wrong passwords on CLIENT01 turn into a brute-force alert, at the same threshold that locks the account:

![Rule 100104 brute-force alert](images/detections/100104-alert.jpg)

A port scan against CLIENT01 is caught by the endpoint firewall and raised as a possible scan:

![Rules 100110 and 100111](images/attack-simulation/wfp-port-scan-alerts.jpg)

| Agents active | Group Policy applied on CLIENT01 |
| --- | --- |
| ![Two Wazuh agents active](images/wazuh/two-agents-active.jpg) | ![gpresult on CLIENT01](images/active-directory/client01-gpresult.jpg) |

| Firewall logs arriving at WAZUH01 | Decoded with wazuh-logtest |
| --- | --- |
| ![tcpdump on UDP 514](images/pfsense/tcpdump-syslog-arriving.jpg) | ![wazuh-logtest output](images/pfsense/wazuh-logtest-decode.jpg) |

The full attack walk-through, with what Kali saw next to what the SOC saw, is in [`docs/attack-simulation.md`](docs/attack-simulation.md).

## Repository layout

```
.
├── README.md
├── LICENSE
├── docs/
│   ├── build-guide.md          phase-by-phase build, checks and troubleshooting
│   ├── detections.md           every custom rule: test, raw event, rule, alert
│   └── attack-simulation.md    Kali tests against the lab and what was detected
├── configs/
│   ├── wazuh/                  local_rules.xml, local_decoder.xml, ossec.conf snippets, saved searches
│   ├── pfsense/                interfaces, firewall policy, log forwarding
│   └── windows/                AD design, users, GPOs, password policy, RDP
├── diagrams/
│   └── medcore-network-architecture.drawio
└── images/                     architecture, AD, Wazuh, detection, pfSense and attack screenshots
```

## Rebuilding the lab

You need VMware Workstation (or another hypervisor with isolated virtual networks) and roughly 24 GB of RAM for five VMs. Follow [`docs/build-guide.md`](docs/build-guide.md) phase by phase. Windows Server 2022 and Windows 11 Enterprise evaluation images are free from Microsoft. Use your own passwords: none are stored in this repository.

Run the attack tests only against machines you own.

## What I practised

- Designing network zones and a firewall policy around what each zone actually needs
- Building an AD domain with a clean OU structure, department users, security groups and GPOs
- Deploying a SIEM, enrolling agents and adding Sysmon telemetry
- Writing Wazuh rules: child rules on built-in IDs, field matching with PCRE2, frequency and correlation rules with `if_matched_sid` and `same_srcip`
- Writing a custom decoder for pfSense `filterlog` and testing it with `wazuh-logtest`
- Proving the pipeline layer by layer: `Get-WinEvent` on the endpoint, `tcpdump` on the SIEM, then Discover
- Running controlled scans and probes from an untrusted network and confirming each one was both blocked and detected
- Treating a finding (RPC reachable from the guest network) as a reason to add a control, then re-testing

## Licence

[MIT](LICENSE)
