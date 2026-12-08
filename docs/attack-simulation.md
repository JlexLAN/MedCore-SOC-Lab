# Attack simulation from the Guest/Test network

A Kali Linux VM on the Guest/Test network (VMnet4, 10.0.30.100 by DHCP) played the part of an untrusted device: a visitor's laptop or a compromised guest machine. Every test was run against my own lab VMs only.

The question each time: **did the control block it, and did the SOC see it?**

## 1. First contact with CLIENT01

The first connection from Kali to CLIENT01 showed up straight away as a Sysmon network event (rule 100101) on the endpoint.

![Sysmon Event 3 from the Kali test](../images/attack-simulation/kali-connection-seen-by-sysmon.jpg)

## 2. Port scan of CLIENT01

```bash
nmap -sS -Pn --top-ports 20 10.0.10.50
```

![nmap top 20 ports on CLIENT01](../images/attack-simulation/nmap-top20-client01.jpg)

Windows Defender Firewall dropped almost everything (filtered), and only 135/tcp answered. On the Wazuh side, the drops arrived as 5152 / 5157 events. Rule 100110 logged each one and 100111 raised a level 10 *possible port scan* alert.

![WFP blocks and port-scan alerts](../images/attack-simulation/wfp-port-scan-alerts.jpg)

**Finding:** the Guest/Test network could still reach the workstation LAN at the network level. Only the endpoint firewall stood in the way, and RPC on 135 was reachable. That led to the pfSense *Block Guest/Test to LAN* rule in step 4.

## 3. Targeted service checks with netcat

```bash
nc -nvz -w 3 10.0.10.50 3389   # RDP
nc -nvz -w 3 10.0.10.50 445    # SMB
```

| Test | Result on Kali | What Wazuh saw |
| --- | --- | --- |
| RDP 3389 | ![](../images/attack-simulation/netcat-rdp-blocked.jpg) | ![](../images/attack-simulation/netcat-rdp-wfp-alerts.jpg) |
| SMB 445 | ![](../images/attack-simulation/netcat-smb-blocked.jpg) | ![](../images/attack-simulation/netcat-smb-wfp-alerts.jpg) |

Both timed out, and the SMB alerts show the source address 10.0.30.100 and destination port 445, which is what an analyst needs to start an investigation.

## 4. Network-level block and detection

I added a pfSense rule on OPT2 that blocks *OPT2 subnets* to *LAN subnets* with logging on, forwarded the firewall log to Wazuh, and wrote the pfSense decoder and rules 100120 to 100123 (details in [detections](detections.md) and [pfSense config](../configs/pfsense/firewall-and-logging.md)).

Testing SMB again from Kali produced blocks at pfSense, decoded with source, destination, port, interface (`em3` = OPT2) and direction:

![pfSense blocks for the netcat test](../images/pfsense/netcat-block-alerts.jpg)

## 5. Scan of the domain controller's sensitive services

```bash
sudo nmap -Pn -p 135,139,445,3389,5985,5986 10.0.10.10
```

![nmap against DC1](../images/attack-simulation/nmap-dc1-sensitive-ports.jpg)

Every port came back filtered: pfSense dropped the traffic before it reached DC1. Wazuh raised 100122 for each sensitive port and 100123 once the attempts repeated from the same source:

![100122 and 100123 for the DC1 scan](../images/attack-simulation/dc1-scan-pfsense-alerts.jpg)

## Results

| Test | Blocked by | Detected by | Alert level |
| --- | --- | --- | --- |
| Port scan of CLIENT01 | Windows Defender Firewall | 100110 / 100111 | 5 / 10 |
| RDP and SMB probes of CLIENT01 | Windows Defender Firewall | 100110 | 5 |
| SMB probe after the pfSense rule | pfSense OPT2 rule | 100121 | 10 |
| Sensitive-port scan of DC1 | pfSense OPT2 rule | 100122 / 100123 | 10 / 12 |

Defence in depth worked as intended: the endpoint firewall caught what got past the network, the network rule then stopped it earlier, and both layers fed the same SIEM.
