# Active Directory and Group Policy

## Domain

| Setting | Value |
| --- | --- |
| Domain | `medcore.internal` (NetBIOS `MEDCORE`) |
| Domain controller | DC1, Windows Server 2022, 10.0.10.10 |
| DC1 roles | AD DS, DNS, DHCP for the LAN, AD CS |
| Member workstation | CLIENT01, Windows 11, 10.0.10.50 |
| Clients use | DNS 10.0.10.10, gateway 10.0.10.1 |

## OU design

Everything the lab creates lives under one top-level OU, so policies never touch the built-in containers:

```
medcore.internal
└── MedCore
    ├── Computers   CLIENT01 (GPOs below are linked here)
    ├── Groups      security groups such as SG_IT_Admins
    └── Users       department test users
```

![AD Users and Computers showing the MedCore OU](../../images/active-directory/ad-ou-structure.jpg)

## Test users

One user per department, so access rules can be checked from each point of view:

| Department | User | Purpose |
| --- | --- | --- |
| IT | it.admin | Domain and admin support testing |
| Clinical | doctor.one | Medical staff permissions |
| Clinical | nurse.one | Clinical staff permissions |
| Administration | reception.one | Front-desk and admin permissions |
| Finance | finance.one | Finance share access |
| Management | manager.one | Wider read access |

## Group Policy Objects

| GPO | Linked to | Purpose |
| --- | --- | --- |
| Default Domain Policy | Domain | Password and lockout policy (below) |
| Logon Script Policy | MedCore | Logon script that maps a network share (`Admin` on `A:` for CLIENT01) |
| Software Restriction Policy | MedCore | Limits where executables may run |
| Endpoint Security Policy | MedCore/Computers | Baseline endpoint settings |
| USB Restriction Policy | MedCore/Computers | Restricts removable storage |
| RDP Security Policy | MedCore/Computers | Allows Remote Desktop through Windows Defender Firewall (predefined *Remote Desktop* rules) |
| Local Admin Restrictions Policy | MedCore/Computers | Controls who sits in the local Administrators group |
| Windows Update Policy | MedCore/Computers | Update behaviour for workstations |

![GPOs linked to the Computers OU](../../images/active-directory/gpos-linked-to-computers-ou.jpg)

The logon script maps the share on CLIENT01:

![Mapped drive on CLIENT01](../../images/active-directory/client01-mapped-drive.jpg)

`gpresult /r /scope computer` on CLIENT01 confirms every GPO applies from DC1:

![gpresult on CLIENT01](../../images/active-directory/client01-gpresult.jpg)

### Password and lockout policy

| Setting | Value |
| --- | --- |
| Minimum password length | 8 |
| Maximum password age | 42 days |
| Minimum password age | 1 day |
| Password history | 24 |
| Lockout threshold | 5 failed attempts |
| Lockout duration | 15 minutes |
| Lockout observation window | 15 minutes |

![net accounts on DC1](../../images/active-directory/domain-password-lockout-policy.jpg)

The brute-force rule in Wazuh (5 failures in 2 minutes) lines up with the lockout threshold, so the SOC alert fires at the same point the account locks.

### Local administrators

With the Local Admin Restrictions Policy applied, CLIENT01's Administrators group holds the built-in Administrator, a `localadmin` account, `MEDCORE\Domain Admins` and the `MEDCORE\SG_IT_Admins` group. IT staff get admin rights through group membership, not by being added one by one.

![CLIENT01 local Administrators group](../../images/active-directory/client01-local-administrators.jpg)

### RDP through Group Policy

The RDP Security Policy uses the *New Inbound Rule* wizard under *Computer Configuration > Policies > Windows Settings > Security Settings > Windows Defender Firewall with Advanced Security > Inbound Rules*, picks the predefined **Remote Desktop** group, keeps all three rules and sets **Allow the connection**.

| Choose the predefined group | Keep the three rules | Allow |
| --- | --- | --- |
| ![](../../images/active-directory/gpo-rdp-firewall-rule-1-type.jpg) | ![](../../images/active-directory/gpo-rdp-firewall-rule-2-rules.jpg) | ![](../../images/active-directory/gpo-rdp-firewall-rule-3-allow.jpg) |

After a `gpupdate /force`, RDP from the LAN to CLIENT01 works with a domain account:

| Connect as `MEDCORE\Administrator` | Session open |
| --- | --- |
| ![](../../images/active-directory/rdp-to-client01-login.jpg) | ![](../../images/active-directory/rdp-to-client01-connected.jpg) |

RDP is still blocked from the Guest/Test network: see the netcat tests in the [attack simulation](../../docs/attack-simulation.md).
