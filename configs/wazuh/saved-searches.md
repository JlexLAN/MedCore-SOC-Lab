# Saved searches in Wazuh Discover

Six saved searches give a quick triage view without building a full dashboard. They are numbered so they sort in the order I check them.

| # | Name | Query (DQL) |
| --- | --- | --- |
| 01 | Guest Recon Alerts | `rule.id:100122 OR rule.id:100123` |
| 02 | pfSense Firewall Alerts | `rule.groups:pfsense` |
| 03 | pfSense Firewall Blocks | `rule.groups:pfsense AND data.action:block` |
| 04 | Windows WFP Detections | `rule.id:100110 OR rule.id:100111` |
| 05 | Sysmon Endpoint Activity | `data.win.system.providerName:"Microsoft-Windows-Sysmon"` |
| 06 | Powershell Activity | `rule.groups:powershell OR rule.id:100102` |

The names come from the lab (see [`images/wazuh/saved-searches.jpg`](../../images/wazuh/saved-searches.jpg)). Search 01 is the one shown in the screenshot, `agent.name:wazuh01 AND (rule.id:100122 OR rule.id:100123)`; the other queries are the filters I would use for each name.

## Useful columns

For the firewall searches, add these fields as columns so each row reads like a firewall log line:

`data.srcip`, `data.srcport`, `data.dstip`, `data.dstport`, `data.action`, `data.interface`, `data.direction`, `rule.id`, `rule.level`, `rule.description`

For the Windows searches:

`agent.name`, `rule.id`, `rule.level`, `rule.description`, `data.win.system.eventID`, `data.win.system.providerName`
