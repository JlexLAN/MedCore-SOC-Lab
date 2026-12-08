# Build guide

The lab runs on VMware Workstation on a single PC. I built it in phases between May and June 2026 and checked each phase before starting the next.

## Virtual machines

| VM | OS | Network | Address | Role |
| --- | --- | --- | --- | --- |
| pfSense | pfSense CE | VMnet8, 2, 3, 4 | .1 on each internal subnet | Router, firewall, segmentation, syslog source |
| DC1 | Windows Server 2022 (evaluation) | VMnet2 | 10.0.10.10 | AD DS, DNS, DHCP, Group Policy, Wazuh agent, Sysmon |
| CLIENT01 | Windows 11 Enterprise (evaluation) | VMnet2 | 10.0.10.50 | Domain-joined workstation, Wazuh agent, Sysmon |
| WAZUH01 | Ubuntu Server LTS | VMnet3 | 10.0.20.10 | Wazuh 4.14 all-in-one (manager, indexer, dashboard) |
| Kali | Kali Linux | VMnet4 | 10.0.30.100 (DHCP) | Controlled attack and scan generation |

VMnet2, 3 and 4 are host-only networks with VMware's DHCP turned off, so pfSense is the only way between them.

## Phase 1: Network and segmentation

1. Create VMnet2, VMnet3 and VMnet4 as host-only networks in the Virtual Network Editor.
2. Give the pfSense VM four NICs: VMnet8 (WAN), VMnet2 (LAN), VMnet3 (OPT1), VMnet4 (OPT2).
3. Assign the interfaces and addresses from [`configs/pfsense/firewall-and-logging.md`](../configs/pfsense/firewall-and-logging.md) and rename OPT1 to SERVER and OPT2 to GUEST.
4. Add the zone policy from the same file.

**Check:** a VM on each subnet can ping its own gateway and reach the Internet; the guest subnet cannot reach the LAN.

## Phase 2: Active Directory

1. Install Windows Server 2022 on DC1 with a static 10.0.10.10.
2. Add AD DS and promote to a new forest `medcore.internal`. Add DNS and DHCP for the LAN scope.
3. Build the `MedCore` OU with Computers, Groups and Users, plus one test user per department.
4. Join CLIENT01 to the domain and move it into `MedCore/Computers`.
5. Create and link the GPOs, then run `gpupdate /force` on CLIENT01.

Details: [`configs/windows/active-directory-and-gpo.md`](../configs/windows/active-directory-and-gpo.md).

**Check:** `gpresult /r /scope computer` on CLIENT01 lists every GPO, and RDP from the LAN works.

## Phase 3: Wazuh SIEM

1. Install Ubuntu Server on WAZUH01 with a static 10.0.20.10.
2. Run the Wazuh all-in-one installation assistant. Save the generated admin password somewhere safe (not in the lab folder) and change it after the first login.
3. Open `https://10.0.20.10` from CLIENT01 and deploy agents to CLIENT01 and DC1 from *Deploy new agent*.

**Check:** both agents show as active.

![Two agents active](../images/wazuh/two-agents-active.jpg)

Windows logon and logoff events from both machines start appearing straight away:

| CLIENT01 | DC1 |
| --- | --- |
| ![](../images/wazuh/client01-events.jpg) | ![](../images/wazuh/dc1-events.jpg) |

Adding the `rule.id`, `agent.ip` and `data.win.system.eventID` columns makes each row traceable to a Windows event ID (4624 logon, 4625 failure, 4634 logoff):

![DC1 logon events with rule and event IDs](../images/wazuh/dc1-logon-events-with-ids.jpg)

## Phase 4: Sysmon telemetry

1. Install Sysmon on CLIENT01 and DC1 with a configuration file (`Sysmon64.exe -accepteula -i <config.xml>`).
2. Confirm events are written locally:

   ```powershell
   Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 10 |
     Select-Object TimeCreated, Id, ProviderName, Message
   ```

   ![Sysmon events on CLIENT01](../images/wazuh/sysmon-events-on-client01.jpg)

3. Add the Sysmon `<localfile>` block to each agent's `ossec.conf` ([snippet](../configs/wazuh/agent-ossec-conf-snippet.xml)) and restart the agent.

   ![ossec.conf with the Sysmon block](../images/wazuh/agent-ossec-conf-sysmon-block.jpg)

**Check:** Wazuh's built-in Sysmon rules (the 92xxx range) start firing.

![Built-in Sysmon alert from CLIENT01](../images/wazuh/sysmon-alert-client01.jpg)

![Built-in Sysmon alerts from DC1](../images/wazuh/sysmon-alerts-dc1.jpg)

## Phase 5: Custom detections

Write, test and validate rules 100101 to 100111. See [detections](detections.md).

## Phase 6: Attack simulation and pfSense log forwarding

Bring up Kali on the guest network, test what it can reach, add the pfSense block rule with logging, forward the firewall log to Wazuh and add the pfSense decoder and rules 100120 to 100123. See [attack simulation](attack-simulation.md) and [`configs/pfsense/firewall-and-logging.md`](../configs/pfsense/firewall-and-logging.md).

## Phase 7: Saved searches

Save one Discover search per detection area so triage starts from a list, not a blank query bar.

![Saved searches](../images/wazuh/saved-searches.jpg)

Queries: [`configs/wazuh/saved-searches.md`](../configs/wazuh/saved-searches.md).

## Troubleshooting notes

| Symptom | Cause and fix |
| --- | --- |
| No pfSense alerts at all | Check the network path first: `tcpdump -ni any 'udp port 514'` on WAZUH01 showed the logs arriving, which ruled out pfSense and the firewall and pointed at the decoder. |
| Wrong decoder kept winning | After editing, I removed the old decoder and rule versions and re-tested with `wazuh-logtest` until phase 2 named the right decoder and phase 3 the right rule. |
| Port-scan rule never fired | 5152 and 5157 are in the agent's default Security exclusion query. They have to be taken out, and Filtering Platform auditing switched on. |
