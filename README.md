# SOC Detection Lab — Azure + Wazuh SIEM

A cloud-hosted Security Operations Center (SOC) lab. I deployed a Wazuh SIEM in Azure, monitored a Windows Server endpoint with Sysmon, simulated attacker techniques from a separate Linux VM, measured what the default ruleset caught, and wrote **custom detection rules** to close the gaps. Each rule is mapped to MITRE ATT&CK.

![Wazuh dashboard](screenshots/00-wazuh-dashboard.png)

## Architecture

```
                    Azure VNet 10.0.0.0/24 (Sweden Central)
 ┌───────────────────────┐      ┌────────────────────────┐      ┌───────────────────────┐
 │ attacker (Ubuntu)     │ ───▶ │ win-victim (Win 2022)  │ ───▶ │ wazuh (Ubuntu 24.04)  │
 │ 10.0.0.6              │ RDP  │ 10.0.0.5               │ logs │ 10.0.0.4              │
 │ nmap, hydra           │ scan │ Wazuh agent + Sysmon   │ 1514 │ manager/indexer/UI    │
 └───────────────────────┘      └────────────────────────┘      └───────────────────────┘
        NSGs: all inbound management ports (SSH/RDP/443) restricted to a single admin IP
```

| VM | Size | Role |
|---|---|---|
| wazuh | Standard_F2as_v6 (2 vCPU, 8 GB) | Wazuh 4.14 all-in-one (manager, indexer, dashboard) |
| win-victim | Standard_F2als_v6 | Windows Server 2022, Wazuh agent, Sysmon (SwiftOnSecurity config) |
| attacker | Standard_F2als_v6 | Ubuntu 24.04 with nmap and hydra |

## Attacks simulated

| # | Technique | MITRE | Command |
|---|---|---|---|
| 1 | Network service discovery | T1046 | `nmap -Pn -sS 10.0.0.5` |
| 2 | RDP password guessing | T1110.001 | `hydra -l fakeuser -P pass.txt -t 4 rdp://10.0.0.5` |
| 3 | Create local account + add to Administrators | T1136.001, T1098 | `net user backdoor ... /add` then `net localgroup administrators backdoor /add` |
| 4 | Obfuscated PowerShell | T1059.001, T1027 | `powershell -enc <base64>` |

## Results: default ruleset vs custom rules

| Attack | Default Wazuh rules | My custom rule |
|---|---|---|
| Port scan | ❌ Not detected (host-based agent; SYN scan leaves no Windows log) | — gap documented (needs network IDS) |
| RDP brute force | ✅ 60204 "Multiple Windows Logon Failures" (level 10), no source IP in title | ✅ **100102**: level 12, 5 failures in 60s **per source IP**, names the attacker (10.0.0.6) |
| New admin account | ✅ 60109 / 60154 (event log 4720 / 4732) | ✅ **100101**: catches the `net localgroup administrators /add` **command itself** via Sysmon process creation |
| Encoded PowerShell | ❌ **Not detected** | ✅ **100100**: level 12, flags `-enc`/`-EncodedCommand` with the full command line |

Custom rules: [`rules/local_rules.xml`](rules/local_rules.xml)

![Encoded PowerShell detected by custom rule 100100](screenshots/10-custom-rule-100100-encoded-ps.png)
![Brute force detected by custom rule 100102](screenshots/11-custom-rule-100102-bruteforce.png)
![Admin group add detected by custom rule 100101](screenshots/12-custom-rule-100101-admin-add.png)

## Findings and lessons learned

- **Detection gap closed:** obfuscated PowerShell, one of the most common initial-execution techniques, produced no alert with the default ruleset. Rule 100100 now catches it at level 12.
- **Admin activity looks like attack activity.** My own setup scripts (downloading Sysmon with `Invoke-WebRequest`, Azure Run Command) triggered *Ingress Tool Transfer* and rule 92205 more than 10 times. In production these would be tuned with allow-lists for known admin tooling.
- **Alert de-duplication:** 10 Hydra attempts raised rule 100102 twice (two windows of 5). Adding `ignore="120"` would cut duplicate pages for the on-call analyst.
- **Host-based vs network-based detection:** the Wazuh agent missed the port scan entirely. Adding Suricata on a network tap would cover reconnaissance.
- **Internet exposure is immediate:** within minutes of deployment, with SSH open to `0.0.0.0/0`, the Wazuh server logged 700+ alerts from internet bots. All NSG rules were then restricted to a single admin IP.

## Screenshots

| File | Shows |
|---|---|
| 01-agent-active.png | Windows agent enrolled and active |
| 02-sysmon-events-mitre.png | Sysmon telemetry flowing, mapped to MITRE ATT&CK |
| 03-nmap-scan.png | Reconnaissance from the attacker VM |
| 04-hydra-rdp-bruteforce.png | RDP password guessing |
| 05-persistence-encoded-ps.png | Persistence and encoded PowerShell executed via Azure Run Command |
| 06/07-*.png | Built-in detections and MITRE mapping |
| 08-builtin-rule-ids.png | Which default rules fired |
| 09-custom-rules-loaded.png | Custom rules validated with `wazuh-analysisd -t` |
| 10–12-*.png | Each custom rule firing |

## Tools

- [Wazuh 4.14](https://documentation.wazuh.com/current/quickstart.html), an open-source SIEM/XDR
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) (Microsoft Sysinternals)
- [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- Microsoft Azure (VMs, VNet, NSGs, Run Command, CLI)
- nmap, hydra

## Next steps

- Add Suricata for network-layer detection (close the port-scan gap)
- Tune false positives from admin tooling (rule 92205, Run Command)
- Add Wazuh active response to auto-block brute-force source IPs
- Migrate to [sysmon-modular](https://github.com/olafhartong/sysmon-modular) for broader ATT&CK coverage
