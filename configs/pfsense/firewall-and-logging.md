# pfSense: interfaces, firewall policy and log forwarding

## Interfaces

| pfSense interface | VMware network | Address | Zone |
| --- | --- | --- | --- |
| WAN | VMnet8 (NAT) | DHCP from VMware | Internet |
| LAN | VMnet2 | 10.0.10.1/24 | Zone 1: workstations and DC1 |
| OPT1 / SERVER | VMnet3 | 10.0.20.1/24 | Zone 2: internal services and SOC (WAZUH01) |
| OPT2 / GUEST | VMnet4 | 10.0.30.1/24 | Zone 3: guest and security testing (Kali) |

## Firewall policy

| From | To | Policy |
| --- | --- | --- |
| LAN | SERVER | Allow Wazuh traffic only: HTTPS 443 (dashboard), 1514/1515 (agent events and enrolment), 55000 (API) where needed |
| LAN | WAN | Allow |
| SERVER | WAN | Allow updates and NTP |
| SERVER | LAN | Restricted to management traffic |
| GUEST/TEST | LAN | **Block and log** |
| GUEST/TEST | SERVER | Block by default |
| GUEST/TEST | WAN | Allow |

### Block Guest/Test to LAN

![pfSense rule blocking OPT2 subnets to LAN subnets](../../images/pfsense/block-guest-to-lan-rule.jpg)

| Field | Value |
| --- | --- |
| Action | Block (silent drop) |
| Interface | OPT2 |
| Address family | IPv4 |
| Protocol | Any |
| Source | OPT2 subnets |
| Destination | LAN subnets |
| Log | Enabled, so every drop reaches Wazuh |
| Description | Block Guest/Test to LAN |

Logging is the important part: without it the drop happens silently and the SOC never sees the attempt.

## Sending firewall logs to Wazuh

1. **Status > System Logs > Settings**
2. Under *Remote Logging Options*, tick **Enable Remote Logging**.
3. Remote log server: `10.0.20.10:514` (WAZUH01).
4. Remote syslog contents: **Firewall Events**.
5. Log message format: **syslog (RFC 5424)**. I started with the default BSD format and later switched; the decoder in [`configs/wazuh/local_decoder.xml`](../wazuh/local_decoder.xml) covers both.
6. On WAZUH01, add the `<remote>` block from [`manager-syslog-snippet.xml`](../wazuh/manager-syslog-snippet.xml) and restart the manager.
7. Confirm packets arrive before touching decoders:

   ```bash
   sudo tcpdump -ni any -A 'udp port 514'
   ```

   ![filterlog lines arriving on UDP 514](../../images/pfsense/tcpdump-syslog-arriving.jpg)

8. Paste one captured line into `sudo /var/ossec/bin/wazuh-logtest` and check that phase 2 decodes the fields and phase 3 fires the expected rule.

   ![wazuh-logtest decoding a pfSense block](../../images/pfsense/wazuh-logtest-decode.jpg)
