# Detections

Every custom rule followed the same loop:

1. **Generate** the activity on purpose (a PowerShell command, a wrong password, a scan from Kali).
2. **Confirm the raw event exists** on the endpoint with `Get-WinEvent`, or on WAZUH01 with `tcpdump`, before blaming Wazuh.
3. **Look at what Wazuh already does** with the event (built-in rule IDs and levels).
4. **Write the rule** in `local_rules.xml`, test it with `wazuh-logtest`, restart the manager.
5. **Repeat the activity** and confirm the new rule ID appears in Discover.

All rules are in [`configs/wazuh/local_rules.xml`](../configs/wazuh/local_rules.xml).

## Summary

| Rule | Level | Source | Fires when | MITRE ATT&CK (closest) |
| --- | --- | --- | --- | --- |
| 100101 | 6 | Sysmon Event 3 | Any network connection logged by Sysmon | T1046 context, C2 hunting |
| 100102 | 8 | Sysmon Event 1 | `powershell.exe` started with `-nop`, `-noprofile` or `-ExecutionPolicy Bypass` | T1059.001 PowerShell |
| 100103 | 7 | Security 4625 | Failed **interactive** logon (logon type 2) | T1110 Brute Force |
| 100104 | 10 | 100103 x5 in 120 s | Five interactive failures within 2 minutes | T1110.001 Password Guessing |
| 100110 | 5 | Security 5152 / 5157 | Windows Filtering Platform dropped a packet or connection | T1046 context |
| 100111 | 10 | 100110 x8 in 60 s | Eight WFP drops within a minute: likely port scan | T1046 Network Service Discovery |
| 100120 | 5 | pfSense filterlog | Any decoded pfSense TCP event | |
| 100121 | 10 | 100120 + `action=block` | pfSense blocked a Guest/Test device reaching a protected host | |
| 100122 | 10 | 100121 | The blocked port is a sensitive service (SMB, NetBIOS, RPC, RDP, WinRM) | T1021 Remote Services (attempt) |
| 100123 | 12 | 100122 x4, same source | Repeated attempts on sensitive services from one Guest/Test host | T1046 Network Service Discovery |

## 100101: Sysmon network connections

After adding the Sysmon channel to the agent's `ossec.conf`, I tested the path from CLIENT01 to WAZUH01 and then checked Sysmon had logged the connection before writing the rule.

| `Test-NetConnection` to 443 and 1514 | Sysmon Event 3 for the 443 connection |
| --- | --- |
| ![](../images/detections/100101-test-netconnection.jpg) | ![](../images/detections/100101-sysmon-event3-query.jpg) |

```xml
<rule id="100101" level="6">
  <if_group>sysmon_event3</if_group>
  <description>Sysmon Event ID 3: Network connection detected</description>
</rule>
```

Rule as written on WAZUH01: [screenshot](../images/detections/100101-rule-xml.jpg).

![Rule 100101 in Discover](../images/detections/100101-alert.jpg)

This rule is deliberately broad. It proved the pipeline and later caught the first Kali connection to CLIENT01 (see [attack simulation](attack-simulation.md)). In a real SOC it would be tuned down to unusual processes or destinations.

## 100102: Suspicious PowerShell parameters

Test command:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'SIEM validation test'"
```

![Test command and the Sysmon events it produced](../images/detections/100102-powershell-test-command.jpg)

Wazuh's built-in Sysmon rules already saw *PowerShell spawned PowerShell* (92027, level 4) and an executable dropped in a suspicious folder (92213, level 15), but nothing called out the bypass flags themselves.

![Built-in alerts before the custom rule](../images/detections/100102-builtin-alerts-before-custom-rule.jpg)

```xml
<rule id="100102" level="8">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)powershell\.exe.*(-nop|-noprofile|-executionpolicy|executionpolicy\s+bypass|bypass)</field>
  <description>Suspicious Powershell execution detected: monitored command-line parameter used</description>
</rule>
```

Rule as written on WAZUH01: [screenshot](../images/detections/100102-rule-xml.jpg).

![Rule 100102 alert](../images/detections/100102-alert.jpg)

## 100103 and 100104: Failed logons and brute force

Wazuh's 60122 fires on every 4625, including service and network logons. 100103 narrows it to logon type 2 (someone at the keyboard), and 100104 correlates five of them in two minutes, matching the domain lockout threshold of five.

```xml
<rule id="100103" level="7">
  <if_sid>60122</if_sid>
  <field name="win.eventdata.logonType">^2$</field>
  <description>Windows interactive failed logon detected</description>
</rule>

<rule id="100104" level="10" frequency="5" timeframe="120">
  <if_matched_sid>100103</if_matched_sid>
  <description>Multiple Windows interactive failed logons detected within 2 minutes</description>
</rule>
```

Rules as written on WAZUH01: [100103](../images/detections/100103-rule-xml.jpg), [100104](../images/detections/100104-rule-xml.jpg).

| Single failures (100103) | Fifth failure raises 100104 |
| --- | --- |
| ![](../images/detections/100103-alert.jpg) | ![](../images/detections/100104-alert.jpg) |

## 100110 and 100111: Port scan seen by the endpoint firewall

When the Kali VM scanned CLIENT01, Windows Defender Firewall dropped the packets and logged 5152 / 5157. These IDs are excluded by the agent's default Security query, so they have to be allowed through first (see [`agent-ossec-conf-snippet.xml`](../configs/wazuh/agent-ossec-conf-snippet.xml)).

```xml
<rule id="100110" level="5">
  <if_sid>60104</if_sid>
  <field name="win.system.eventID">^5152$|^5157$</field>
  <description>Windows Filtering Platform blocked packet or connection detected</description>
</rule>

<rule id="100111" level="10" frequency="8" timeframe="60">
  <if_matched_sid>100110</if_matched_sid>
  <description>Possible port scan detected through repeated Windows Filtering Platform blocks</description>
</rule>
```

Rules as written on WAZUH01: [screenshot](../images/detections/100110-100111-rule-xml.jpg).

![100110 drops and 100111 port-scan alerts](../images/attack-simulation/wfp-port-scan-alerts.jpg)

## 100120 to 100123: Network-level detection from pfSense

Endpoint logs only cover machines with an agent. Forwarding pfSense's firewall log means a scan is seen even when it targets a host without one, and it is seen at the network edge before it reaches the endpoint.

The chain:

- **100120** turns every decoded pfSense TCP line into an event with source, destination and ports.
- **100121** raises blocked attempts from the Guest/Test network to level 10.
- **100122** flags blocks aimed at the services an attacker would want (135, 139, 445, 3389, 5985, 5986).
- **100123** correlates four of those from the same source into a reconnaissance alert at level 12.

![100122 and 100123 in Discover](../images/detections/100122-100123-correlation-alerts.jpg)

The decoder and the first version of the rules:

| Decoder | Rules (first version) |
| --- | --- |
| ![](../images/pfsense/decoder-first-version.jpg) | ![](../images/pfsense/rules-first-version.jpg) |

## Tuning notes

- **Level choice.** Single events stay at 5 to 8; anything that needs a person looking at it (brute force, scan, recon) is 10 or above.
- **Frequency rules use `if_matched_sid`**, so the correlation only counts my already-filtered events, not every 4625 or 5152 on the box.
- **100101 is noisy** on purpose. It was a pipeline test and would be scoped to specific processes or destinations before going near production.
