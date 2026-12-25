# Windows Fundamentals and Incident Response Field Guide

A practical reference for Windows 10, 11 and Windows Server: the basics, the built-in tools, Command Prompt and PowerShell commands, the Event IDs that matter, where attackers hide, and a step-by-step playbook for when an incident happens.

*Last updated: December 2026. For education and defensive use. Always follow your organization's own incident response plan and policies.*

## Contents

1. [How to use this guide](#1-how-to-use-this-guide)
2. [Windows basics and built-in security](#2-windows-basics-and-built-in-security)
3. [Built-in tools and how to open them](#3-built-in-tools-and-how-to-open-them)
4. [Command Prompt reference](#4-command-prompt-reference)
5. [PowerShell for investigation](#5-powershell-for-investigation)
6. [Event logs and key Event IDs](#6-event-logs-and-key-event-ids)
7. [Where attackers hide (persistence)](#7-where-attackers-hide-persistence)
8. [Incident response playbook](#8-incident-response-playbook)
9. [Hardening checklist](#9-hardening-checklist)

**Expert reference**

10. [Windows internals for security work](#10-windows-internals-for-security-work)
11. [Know normal: core Windows processes](#11-know-normal-core-windows-processes)
12. [Boot process and startup security](#12-boot-process-and-startup-security)
13. [Registry for investigators](#13-registry-for-investigators)
14. [Forensic artifacts](#14-forensic-artifacts)
15. [Networking and remote access](#15-networking-and-remote-access)
16. [Active Directory fundamentals and attacks to detect](#16-active-directory-fundamentals-and-attacks-to-detect)
17. [Credentials and authentication](#17-credentials-and-authentication)
18. [Advanced defensive features](#18-advanced-defensive-features)
19. [Living off the land and the expert toolkit](#19-living-off-the-land-and-the-expert-toolkit)
20. [Links and further learning](#20-links-and-further-learning)

---

## 1. How to use this guide

Learn the basics in sections 2 to 7, go deeper with the expert reference in sections 10 to 19, and jump straight to section 8 when an incident is happening.

**If something is happening right now, go to the [Incident response playbook](#8-incident-response-playbook).** It tells you what to do in order, and links back to the commands you need.

**Golden rules during an incident**

1. **Don't panic, and don't power the machine off.** Shutting down wipes memory, running processes and network connections, which are evidence.
2. **Contain the network, not the power.** Unplug the network cable, turn off Wi-Fi, or isolate the device with your security tool.
3. **Write everything down, with times.** Note what you saw, what you ran, and when. Use one clock and time zone for all notes.
4. **Look before you change.** Run the read-only commands first. Don't delete files, kill processes or remove accounts until you've recorded them.
5. **Use only built-in or approved tools.** Never download random "fix" or "cleaner" tools during an incident. Microsoft Sysinternals (section 19) is the standard trusted toolkit.
6. **Escalate early.** Tell your manager or security team as soon as you suspect a real incident. Follow your organization's incident response plan if it has one.

**Conventions used here**

- Commands in `code` are typed into Command Prompt (cmd) or PowerShell as stated.
- **(Admin)** means open the tool with *Run as administrator*: right-click Command Prompt or PowerShell and choose **Run as administrator**.
- Commands marked **(changes system)** modify the machine. Everything else only reads information.

---

## 2. Windows basics and built-in security

Knowing what normal looks like is what lets you spot the abnormal: the folders, accounts and permissions below are where you'll look first.

### File system

Windows drives normally use **NTFS**. NTFS supports file permissions, encryption, compression, journaling (crash recovery) and **Alternate Data Streams (ADS)**, a hidden extra stream attached to a file that attackers sometimes use to hide data. Older formats like FAT32 and exFAT (USB sticks) have no permissions, so files there have no Security tab.

| Folder | What it holds | Why it matters in an incident |
| --- | --- | --- |
| `C:\Windows` (`%windir%`) | The operating system | Malware often copies itself here with a system-like name |
| `C:\Windows\System32` | Core system programs and drivers | Real `svchost.exe`, `lsass.exe` etc. live here; the same name elsewhere is suspicious |
| `C:\Windows\SysWOW64` | 32-bit system files on 64-bit Windows | Second place to check for system look-alikes |
| `C:\Windows\System32\winevt\Logs` | Event log files (`.evtx`) | The evidence of what happened; protect it |
| `C:\Program Files`, `C:\Program Files (x86)` | Installed programs | Unknown new programs are worth checking |
| `C:\ProgramData` | Shared app data, hidden by default | Common hiding place for malware |
| `C:\Users\<name>` | Each user's profile | Desktop, Downloads, Documents |
| `C:\Users\<name>\AppData` | Per-user app data (Local, Roaming, LocalLow), hidden | Very common malware location, no admin rights needed |
| `%TEMP%` (`C:\Users\<name>\AppData\Local\Temp`) | Temporary files | Downloaded payloads often run from here |
| `C:\Users\Public` | Shared by all users | Writable by everyone; abused for staging |

### Users, groups and accounts

- **Local accounts** exist on one computer; **domain accounts** come from Active Directory and work across the network.
- **Built-in accounts:** `Administrator` (full control), `Guest` (limited access, disabled by default), `DefaultAccount` and `WDAGUtilityAccount` (used by Windows).
- **Key groups:** `Administrators` (full control), `Users` (standard), `Remote Desktop Users` (can log in remotely), `Guests`.
- **Service accounts:** `SYSTEM` (most powerful, more than Administrator), `LOCAL SERVICE` and `NETWORK SERVICE` (limited).
- Manage them with **Local Users and Groups** (`lusrmgr.msc`) or the `net user` and `net localgroup` commands (section 4).

A new account, or a user suddenly added to Administrators or Remote Desktop Users, is a classic sign of compromise.

### User Account Control (UAC)

UAC makes even administrators run with standard rights until they approve a prompt. The slider (`UserAccountControlSettings.exe`) has four levels:

| Level | Prompts when | Secure Desktop (dimmed) |
| --- | --- | --- |
| Always notify (most secure) | Apps or you change system settings | Yes |
| Notify for apps (default) | Apps make changes | Yes |
| Notify without dimming | Apps make changes | No |
| Never notify (not recommended) | Never | No |

The Secure Desktop stops other programs from clicking "Yes" on the prompt. A machine where UAC was turned off without a reason should be questioned.

### Permissions (NTFS)

Right-click a file or folder, choose **Properties**, then the **Security** tab.

| Permission | Allows |
| --- | --- |
| Full control | Everything, including changing permissions and taking ownership |
| Modify | Read, write, change and delete |
| Read & execute | View and run programs |
| List folder contents | See what's in a folder |
| Read | View contents and attributes |
| Write | Create files and change contents |

**Deny overrides Allow.** Permissions are usually inherited from the parent folder. Use `icacls <path>` to view them from the command line.

### Shares

Shared folders let other computers connect over the network. A share name ending in `$` is **hidden** from network browsing but still reachable by anyone who knows the name and has permission. Default hidden shares are `C$`, `ADMIN$` and `IPC$`; attackers use `C$` and `ADMIN$` to move between machines. Any other `$` share deserves a look.

### Windows Update

Windows Update delivers security updates, feature updates and fixes for Windows and other Microsoft products such as Microsoft Defender.

- **Patch Tuesday:** Microsoft normally releases security updates on the second Tuesday of each month. Urgent fixes for flaws already being exploited are pushed at any time (out-of-band updates).
- **Open it:** **Settings > Windows Update**, or run `control /name Microsoft.WindowsUpdate`.
- **Check what's installed:** **View update history**, `systeminfo`, or `Get-HotFix` in PowerShell.
- **"Some settings are managed by your organization"** means updates are controlled centrally, for example by Group Policy.
- Since Windows 10, updates can be postponed but not skipped; set **active hours** to control when the computer restarts.
- **Look up what an update fixes:** each flaw has a **CVE** number and each fix a **KB** number. Search either in the [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide), and patch anything marked as exploited first.

Unpatched machines are one of the most common ways attackers get in.

### Windows Security

Windows Security is the dashboard for Windows' built-in protection. Open it from **Settings > Update & Security > Windows Security** (Windows 11: **Settings > Privacy & security > Windows Security**), or type `windowsdefender:` in the Run box.

**Status icons:** green = protected, yellow = a recommendation to review, red = needs attention now. Windows Server shows fewer sections than Windows 10 and 11.

| Protection area | What it does |
| --- | --- |
| Virus & threat protection | Microsoft Defender Antivirus: scans, real-time protection, ransomware protection |
| Firewall & network protection | Windows Defender Firewall for each network profile |
| App & browser control | SmartScreen and Exploit protection |
| Device security | Hardware-based protection: Core isolation, security processor (TPM), Secure Boot |

### Virus & threat protection (Microsoft Defender Antivirus)

| Scan | Checks |
| --- | --- |
| Quick scan | Folders where threats are commonly found |
| Full scan | Every file and running program; can take over an hour |
| Custom scan | Only the files and folders you choose |

Right-click any file or folder and choose **Scan with Microsoft Defender** for an on-demand scan.

**Threat history:** **Last scan**; **Quarantined threats** (isolated so they can't run, removed periodically); **Allowed threats** (flagged items someone chose to allow; only allow if you're 100% sure).

| Setting | What it does |
| --- | --- |
| Real-time protection | Finds and stops malware as it tries to install or run. **Keep it on.** |
| Cloud-delivered protection | Faster protection using Microsoft's latest cloud data |
| Automatic sample submission | Sends suspicious files to Microsoft for analysis |
| Controlled folder access | Ransomware protection: only trusted apps can change files in protected folders. Requires real-time protection. |
| Exclusions | Files and folders Defender skips. **Excluded items are never scanned**; attackers add exclusions to hide malware |
| Notifications | Alerts about device health and security |

**Check for updates** downloads the latest virus definitions. Check exclusions with `Get-MpPreference | Select ExclusionPath,ExclusionProcess,ExclusionExtension` (section 5).

### Firewall & network protection

A firewall controls which traffic may pass through the computer's network ports, like a guard checking ID at the door. By default, Windows Firewall **blocks incoming** connections unless a rule allows them, and **allows outgoing** connections unless a rule blocks them.

| Profile | Used for | Typical strictness |
| --- | --- | --- |
| Domain | Networks where the computer can authenticate to a domain controller (work) | Set by the organization |
| Private | Home or trusted networks the user marks as private | Allows sharing and device discovery |
| Public (default) | Coffee shops, airports, hotels, any untrusted network | Strictest; hides the computer from others |

An unplugged network card counts as Public. Each profile can be turned on or off (keep it on) and can **block all incoming connections**. **Allow an app through firewall** lists which apps may communicate on each profile.

**Advanced settings** (`wf.msc`) holds the full rule editor:

| Rule type | Purpose |
| --- | --- |
| Inbound port | Lets a program listening on a TCP or UDP port receive traffic |
| Outbound port | Blocks outgoing traffic on chosen ports |
| Program or service | Applies to a program path, a service, or both |
| ICMP | Allows ping requests and replies (separate rules for IPv4 and IPv6) |
| RPC | Needs two inbound rules: TCP 135 (RPC Endpoint Mapper) and the service's dynamic ports |

**Best practice:** allow only the ports a program needs, combine program and port in one rule, and use environment variables such as `%ProgramFiles%` in paths. Organizations manage firewall rules with Group Policy.

**In an incident:** look for a disabled firewall, or new, broad allow rules pointing to programs in AppData or Temp (`netsh advfirewall firewall show rule name=all`; firewall Event IDs 2004 and 2006).

### App & browser control

**Microsoft Defender SmartScreen** protects against phishing and malware websites, unsafe apps and harmful downloads. It checks sites against a list of reported phishing and malware sites, and judges downloaded files by reputation (hash and digital signature). Settings: **Warn** (you can continue), **Block** (you can't), or **Off** (not recommended).

| SmartScreen warning | Meaning |
| --- | --- |
| Red warning page | The site has been reported as unsafe; don't enter information |
| "Are you trying to visit this website?" | Suspicious traits but not reported; be careful with personal or financial data |
| "Not commonly downloaded" / "Windows protected your PC" | Unknown reputation, not necessarily malicious; be cautious, especially if the file is unsigned or the link was unsolicited |

**Check apps and files** applies SmartScreen to unrecognized apps and files from the web. **Exploit protection** makes it harder for attackers to abuse bugs in programs (for example, data execution prevention and memory layout randomization). Leave the defaults on.

Many infections start with a user clicking **Run anyway** on a SmartScreen warning.

### Device security

- **Core isolation** uses virtualization to create an isolated area of memory.
- **Memory integrity** (HVCI) runs code checks for drivers and core Windows inside that area, so attackers can't insert malicious code into high-security processes. An incompatible old driver can stop it from turning on; otherwise keep it on.
- **Security processor (TPM, Trusted Platform Module):** a tamper-resistant chip that performs cryptographic operations and protects keys for BitLocker, Windows Hello and Secure Boot. Malware can't tamper with its security functions. Windows 11 requires TPM 2.0. Check it in **Security processor details** or with `tpm.msc`.

### BitLocker drive encryption

BitLocker encrypts whole drives (the Windows drive, other internal drives, and removable drives with **BitLocker To Go**) so data is safe if a device is lost, stolen or decommissioned. It uses AES with 128- or 256-bit keys. Without it, anyone can remove the disk and read every file.

- **With a TPM (1.2 or later):** best protection. The TPM checks at startup that the device wasn't tampered with while offline, then releases the key.
- **Extra factors:** a **PIN** before startup, or a **startup key** (a key file on a USB drive) that must be inserted to start or resume.
- **Without a TPM:** BitLocker needs a **startup key on a removable drive** (or a password, which is discouraged and off by default because it can be brute-forced). No preboot integrity check.
- **Recovery key:** a 48-digit backup. Save it to a Microsoft account, Microsoft Entra ID or Active Directory, or export and store it safely. Lose it and the unlock method, and the data is gone.
- **Editions:** Windows Pro, Enterprise, Pro Education/SE and Education. Many devices also get automatic **device encryption**, but not when signed in with only a local account.
- **Check status:** `manage-bde -status` (Admin) or `Get-BitLockerVolume` in PowerShell.

Keep the USB startup key separate from the laptop; a thief who takes both has the key.

### Volume Shadow Copy Service (VSS)

VSS creates **shadow copies**: snapshots (point-in-time copies) of a drive. They are stored in the hidden **System Volume Information** folder on each drive with protection enabled.

With **System Protection** turned on (**Advanced system settings > System Protection** tab, or run `SystemPropertiesProtection`), you can create restore points, run System Restore, configure protection and disk space, and delete restore points. List shadow copies with `vssadmin list shadows` (Admin).

**Ransomware deletes shadow copies** so victims can't recover without paying, commonly with `vssadmin delete shadows /all /quiet` or `wmic shadowcopy delete`. Seeing these commands in process logs (Event ID 4688 or Sysmon) is a strong sign of ransomware. Shadow copies are not a backup: keep **offline or off-site backups**.

---

## 3. Built-in tools and how to open them

Every tool below opens from the Run box: press **Win + R**, type the command, and press Enter (add **Ctrl + Shift + Enter** to run as administrator). They are also in **Start > Windows Administrative Tools** and **Start > Windows System**, and most are listed in the **msconfig > Tools** tab.

| Tool | Run command | Use it for | In an incident, check |
| --- | --- | --- | --- |
| Event Viewer | `eventvwr.msc` | Reading system, security and app logs | Logons, new accounts, new services, cleared logs (section 6) |
| Task Manager | `taskmgr` | Running processes, performance, startup apps | Unknown processes, high CPU or network use |
| Resource Monitor | `resmon` | Per-process CPU, memory, disk and network | Which process talks to which remote address (Network tab) |
| Task Scheduler | `taskschd.msc` | Automated tasks | New or oddly named tasks running scripts or files in user folders |
| Services | `services.msc` | Background services | New services, odd executable paths, Automatic start type |
| Computer Management | `compmgmt.msc` | Tasks, events, shares, users, disks, services in one window | Shared Folders > Shares, Sessions, Open Files |
| Local Users and Groups | `lusrmgr.msc` | Accounts and group membership | New accounts, members of Administrators |
| System Configuration | `msconfig` | Startup troubleshooting, tool launcher | Boot settings changed, Safe Mode set |
| System Information | `msinfo32` | Full hardware and software report | Running tasks, startup programs, environment variables |
| Registry Editor | `regedit` (msconfig lists `regedt32.exe`) | Viewing and editing the registry | Run keys and other persistence (section 7) |
| Performance Monitor | `perfmon` | Performance data live or from logs | Unusual resource spikes over time |
| Device Manager | `devmgmt.msc` | Hardware and drivers | Unknown devices or USB storage |
| Disk Management | `diskmgmt.msc` | Drives and partitions | New or hidden partitions |
| Local Security Policy | `secpol.msc` | Password, lockout and audit policies | Whether auditing is on; weakened policies |
| Group Policy Editor | `gpedit.msc` | Local policy settings (Pro and Server) | Defender or firewall disabled by policy |
| Windows Defender Firewall | `wf.msc` | Firewall rules | New allow rules or a disabled firewall |
| Windows Security | `windowsdefender:` (Run box) | Antivirus, protection history | Threats found, protection turned off, exclusions added |
| Windows Update | `control /name Microsoft.WindowsUpdate` | Updates and update history | Missing security updates |
| TPM Management | `tpm.msc` | Status of the security chip | TPM present and ready |
| BitLocker | `control /name Microsoft.BitLockerDriveEncryption` | Drive encryption | Whether drives are encrypted |
| System Protection | `SystemPropertiesProtection` | Restore points and shadow copies (VSS) | Protection turned off, restore points deleted |
| Control Panel | `control` | Classic settings | Programs and Features: recently installed software |
| Settings | `ms-settings:` | Modern settings | Apps, accounts, updates |
| UAC settings | `UserAccountControlSettings.exe` | Prompt level | Slider set to Never notify |
| Advanced system settings | `sysdm.cpl` | Performance, page file, crash dumps, environment variables | Environment variables changed |
| Command Prompt | `cmd` | Typed commands (section 4) | Run as administrator for full results |
| PowerShell | `powershell` | Advanced commands and scripting (section 5) | Run as administrator for full results |

**System Information and Resource Monitor in short:** msinfo32 is divided into System Summary, Hardware Resources, Components and Software Environment; its search box (Find what) finds items such as `IP address`. Resource Monitor has CPU, Memory, Disk and Network tabs; tick a process to filter every tab to it, and right-click a frozen one and choose **Analyze Wait Chain**.

**msconfig General tab:** **Normal** loads everything, **Diagnostic** loads only basic drivers and services, and **Selective** lets you choose. Use Diagnostic, then Selective, to narrow down what breaks startup, then return to Normal. Startup apps are managed in Task Manager, not msconfig. On Windows Server, check the Startup folder (`shell:startup`) instead.

**Advanced system settings (`sysdm.cpl`) > Advanced tab:** Performance > Settings > Advanced shows the page file (virtual memory on disk). Startup and Recovery > Settings shows the crash dump type: Automatic, Kernel, Small (256 KB), Complete, or None.

---

## 4. Command Prompt reference

These commands are built into Windows and read information unless marked **(changes system)**; run Command Prompt as administrator for complete results.

**Getting help:** add `/?` to almost any command (`ipconfig /?`). The `net` command is the exception: use `net help <subcommand>`, for example `net help user`. Type `help` for a list of commands and `cls` to clear the screen.

**Saving output as evidence:** add `> file.txt` to save, or `>> file.txt` to append. Example: `netstat -ano > E:\IR\netstat.txt`. Save to a USB drive or a new folder, not over existing files.

### System information

| Command | Shows |
| --- | --- |
| `hostname` | Computer name |
| `whoami` | Logged-in user |
| `whoami /all` | User, SID, groups and privileges |
| `whoami /priv` | Privileges of the current account |
| `systeminfo` | OS version, install date, last boot time, installed hotfixes, domain |
| `ver` | Windows version number |
| `set` | All environment variables |
| `echo %date% %time%` | Current date and time, for your notes |
| `driverquery /v` | Installed drivers |
| `gpresult /r` | Group Policies applied to the user and computer |
| `auditpol /get /category:*` (Admin) | Which events Windows is auditing |
| `bcdedit` (Admin) | Boot configuration, such as Safe Mode or test signing |
| `manage-bde -status` (Admin) | BitLocker encryption status of each drive |
| `vssadmin list shadows` (Admin) | Existing shadow copies (restore points) |
| `vssadmin list shadowstorage` (Admin) | Disk space used for shadow copies |

### Users and groups

| Command | Shows or does |
| --- | --- |
| `net user` | All local accounts |
| `net user <name>` | One account: last logon, password set date, groups, active or not |
| `net localgroup` | All local groups |
| `net localgroup administrators` | Who has admin rights |
| `net localgroup "Remote Desktop Users"` | Who can log in remotely |
| `net accounts` | Password and lockout policy |
| `query user` (or `quser`) | Who is logged on now, including remote sessions |
| `net user <name> /domain` | A domain account's details |
| `net user <name> /active:no` (Admin, changes system) | Disables an account |

### Network

| Command | Shows or does |
| --- | --- |
| `ipconfig /all` | Full network settings: IP, MAC, DNS, DHCP |
| `ipconfig /displaydns` | Recently resolved domain names (DNS cache) |
| `netstat -ano` | All connections and listening ports with the owning process ID (PID) |
| `netstat -anob` (Admin) | Same, plus the program name for each connection |
| `route print` | Routing table |
| `arp -a` | Devices this machine recently talked to on the local network |
| `ping <host>` | Whether a host responds |
| `tracert <host>` | The path to a host |
| `nslookup <domain>` | The IP address for a domain name |
| `getmac /v` | Network adapters and their MAC addresses |
| `net share` | Shared folders, including hidden `$` shares |
| `net session` (Admin) | Computers connected to this machine's shares |
| `net use` | Network drives this machine is connected to |
| `netsh advfirewall show allprofiles` | Whether the firewall is on for each profile |
| `netsh advfirewall firewall show rule name=all` | Every firewall rule |
| `netsh wlan show profiles` | Saved Wi-Fi networks |
| `ipconfig /flushdns` (changes system) | Clears the DNS cache; save `/displaydns` first |

**Tip:** match `netstat -ano` PIDs to programs with `tasklist /fi "pid eq <PID>"`.

### Processes

| Command | Shows or does |
| --- | --- |
| `tasklist` | Running processes with PIDs |
| `tasklist /v` | Adds the user running each process and window titles |
| `tasklist /svc` | Which services run inside each process (useful for `svchost.exe`) |
| `tasklist /m` | DLLs loaded by each process |
| `tasklist /fi "pid eq 1234"` | One process by PID |
| `taskkill /pid 1234 /f` (changes system) | Force-stops a process; record it first |

### Services

| Command | Shows or does |
| --- | --- |
| `net start` | Running services |
| `sc query state= all` | All services and their state (note the space after `=`) |
| `sc qc <service>` | A service's executable path, start type and account |
| `sc queryex <service>` | State plus the PID |
| `sc stop <service>` (Admin, changes system) | Stops a service |
| `sc config <service> start= disabled` (Admin, changes system) | Stops it starting again |

### Scheduled tasks

| Command | Shows or does |
| --- | --- |
| `schtasks /query /fo LIST /v` | Every task with its trigger, action and author |
| `schtasks /query /tn "<name>" /v /fo LIST` | One task in detail |
| `schtasks /change /tn "<name>" /disable` (Admin, changes system) | Disables a task without deleting it |

### Registry

| Command | Shows or does |
| --- | --- |
| `reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run` | Programs that start for every user |
| `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | Programs that start for the current user |
| `reg query <key> /s` | A key and everything under it |
| `reg export <key> E:\IR\backup.reg` | Saves a key before you change it |
| `reg delete <key> /v <value>` (Admin, changes system) | Removes one value; export first |

### Files

| Command | Shows or does |
| --- | --- |
| `dir /a` | All files, including hidden and system ones |
| `dir /a /o:-d` | Newest files first |
| `dir /s /b <folder>\*.exe` | Every .exe under a folder, one path per line |
| `dir /r` | Alternate Data Streams attached to files |
| `attrib <file>` | Hidden, system and read-only flags |
| `type <file>` | Contents of a text file |
| `findstr /s /i "password" *.txt` | Searches text inside files |
| `where <program>` | Where a program runs from |
| `certutil -hashfile <file> SHA256` | The file's SHA256 hash, to check with your security team or threat intelligence tools |
| `icacls <path>` | File or folder permissions |
| `forfiles /p C:\Users /s /d +12/16/2026 /c "cmd /c echo @path @fdate"` | Files changed on or after a date (US date format) |
| `tree /f <folder>` | Folder structure |

### Event logs

| Command | Shows or does |
| --- | --- |
| `wevtutil el` | Every event log name |
| `wevtutil qe Security /c:20 /rd:true /f:text` (Admin) | The 20 newest Security events |
| `wevtutil epl Security E:\IR\Security.evtx` (Admin) | Exports the Security log as evidence |
| `wevtutil cl <log>` | Clears a log. **Never run this during an incident**; attackers use it to hide their tracks |

### Microsoft Defender

| Command | Does |
| --- | --- |
| `"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -SignatureUpdate` | Updates virus definitions |
| `"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -Scan -ScanType 1` | Quick scan |
| `"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -Scan -ScanType 2` | Full scan |

**Note:** `wmic` is deprecated and missing from new Windows builds. Use the PowerShell commands in section 5 instead.

---

## 5. PowerShell for investigation

PowerShell shows more than cmd, most importantly the full command line behind each process; open it with **Run as administrator** for these commands.

**Getting help:** `Get-Help <command> -Examples`. Save output with `| Out-File E:\IR\name.txt`, or as a spreadsheet with `| Export-Csv E:\IR\name.csv -NoTypeInformation`.

| Task | PowerShell command |
| --- | --- |
| System summary | `Get-ComputerInfo` |
| Installed updates | `Get-HotFix` |
| Local accounts | `Get-LocalUser \| Select Name,Enabled,LastLogon` |
| Who is an administrator | `Get-LocalGroupMember Administrators` |
| Processes using the most CPU | `Get-Process \| Sort CPU -Descending \| Select -First 20` |
| **Processes with parent and full command line** | `Get-CimInstance Win32_Process \| Select ProcessId,ParentProcessId,Name,CommandLine` |
| Established network connections | `Get-NetTCPConnection -State Established \| Select LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess` |
| Listening ports | `Get-NetTCPConnection -State Listen` |
| DNS cache | `Get-DnsClientCache` |
| Services with their executable paths | `Get-CimInstance Win32_Service \| Select Name,State,StartMode,PathName` |
| Active scheduled tasks | `Get-ScheduledTask \| Where State -ne 'Disabled' \| Select TaskName,TaskPath,State` |
| What a task runs | `(Get-ScheduledTask -TaskName '<name>').Actions` |
| Startup programs | `Get-CimInstance Win32_StartupCommand \| Select Name,Command,Location,User` |
| Run keys | `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run` (repeat with `HKCU:`) |
| Failed logons | `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50` |
| Logons in the last 24 hours | `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddHours(-24)}` |
| Files changed in the last 7 days | `Get-ChildItem C:\Users -Recurse -Force -ErrorAction SilentlyContinue \| Where LastWriteTime -gt (Get-Date).AddDays(-7)` |
| File hash | `Get-FileHash <file> -Algorithm SHA256` |
| Alternate Data Streams | `Get-Item <file> -Stream *` |
| Shares and connected sessions | `Get-SmbShare` and `Get-SmbSession` |
| Firewall on or off | `Get-NetFirewallProfile \| Select Name,Enabled` |
| Defender status | `Get-MpComputerStatus` |
| Threats Defender found | `Get-MpThreatDetection` |
| Defender exclusions (attackers add these) | `Get-MpPreference \| Select ExclusionPath,ExclusionProcess,ExclusionExtension` |
| PowerShell history of the current user | `Get-Content (Get-PSReadLineOption).HistorySavePath` |
| Firewall rules that allow inbound traffic | `Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True \| Select DisplayName,Profile` |
| BitLocker status | `Get-BitLockerVolume` |
| TPM status | `Get-Tpm` |

**Commands that change the system** (record evidence first):

| Action | Command |
| --- | --- |
| Stop a process | `Stop-Process -Id <PID> -Force` |
| Disable an account | `Disable-LocalUser -Name '<name>'` |
| Disable a scheduled task | `Disable-ScheduledTask -TaskName '<name>'` |
| Stop and disable a service | `Stop-Service '<name>'` then `Set-Service '<name>' -StartupType Disabled` |
| Run a Defender quick scan | `Start-MpScan -ScanType QuickScan` |
| Update Defender definitions | `Update-MpSignature` |

**What to look for in command lines:** `-enc` or `-EncodedCommand` (hidden script), `-nop -w hidden`, `IEX` or `DownloadString` (downloading and running code), and system tools running from `AppData`, `Temp` or `ProgramData`. Word or Excel launching PowerShell or cmd is a strong warning sign.

---

## 6. Event logs and key Event IDs

Event logs are the main record of what happened on a machine, and a handful of Event IDs answer most incident questions: who logged on, what was created, and whether someone tried to hide it.

### Logs and event types

Open **Event Viewer** (`eventvwr.msc`). The standard logs are under **Windows Logs**; more detailed ones are under **Applications and Services Logs > Microsoft > Windows**.

| Log | Contains |
| --- | --- |
| Application | Events from programs; each developer decides what to record |
| Security | Logons, account changes, object access; records only what auditing is turned on for |
| System | Windows components: services, drivers, shutdowns |
| Setup | Installation and update events |
| Forwarded Events | Events collected from other machines |

Each event has a level: **Error** (significant problem), **Warning** (possible future problem), **Information** (successful operation), **Success Audit** and **Failure Audit** (security checks that passed or failed, in the Security log).

**Event Viewer tips:** use **Filter Current Log** in the right pane to enter Event IDs (for example `4624,4625`) and a time range. Use **Custom Views** to save filters across several logs. Right-click a log and choose **Save All Events As** to export evidence.

### Security log

| Event ID | Meaning | Why it matters |
| --- | --- | --- |
| 4624 | Successful logon | Who logged on, from where, and how (logon type below) |
| 4625 | Failed logon | Many in a row = password guessing or brute force |
| 4634 / 4647 | Logoff | Shows session length |
| 4648 | Logon with explicit credentials ("run as") | Can show lateral movement |
| 4672 | Special privileges assigned to a new logon | An admin-level logon |
| 4688 | New process created | What ran; needs process auditing, and command lines need an extra policy |
| 4697 | Service installed | Common persistence and attacker tooling |
| 4698 / 4702 / 4699 | Scheduled task created / changed / deleted | Common persistence |
| 4720 | User account created | Attacker backdoor accounts |
| 4722 / 4725 / 4726 | Account enabled / disabled / deleted | Account tampering |
| 4724 | Password reset attempt | Takeover of an account |
| 4728 / 4732 / 4756 | Member added to a global / local / universal group | Watch for additions to Administrators |
| 4740 | Account locked out | Follows many failed logons |
| 4776 | Credential validation (NTLM) | Password checks, often on domain controllers |
| 4768 / 4769 / 4771 | Kerberos ticket requested / service ticket / pre-auth failed | Domain controller events; used to spot Kerberoasting and password spraying |
| **1102** | **Security log cleared** | **Very suspicious: someone hiding their tracks** |

**Logon types in 4624 and 4625:**

| Type | Meaning |
| --- | --- |
| 2 | Interactive (at the keyboard) |
| 3 | Network (file share, many remote tools) |
| 4 | Batch (scheduled task) |
| 5 | Service |
| 7 | Unlock |
| 8 | Network with cleartext password |
| 10 | Remote Desktop (RemoteInteractive) |
| 11 | Cached credentials (offline domain logon) |

**Why a 4625 failed (Sub Status):** `0xC000006A` wrong password, `0xC0000064` user doesn't exist, `0xC0000234` account locked, `0xC0000072` account disabled.

### System log

| Event ID | Meaning |
| --- | --- |
| 7045 | A new service was installed (key persistence indicator) |
| 7036 | A service started or stopped |
| 7040 | A service's start type changed |
| 104 | A log was cleared (System log record) |
| 6005 / 6006 | Event Log service started / stopped (boot and shutdown) |
| 6008 | Unexpected shutdown |
| 1074 | Shutdown or restart started by a user or program |

### Other useful logs

| Log (under Applications and Services Logs > Microsoft > Windows) | Event ID | Meaning |
| --- | --- | --- |
| PowerShell > Operational | 4104 | Script block logged: the actual PowerShell code that ran |
| PowerShell > Operational | 4103 | Module logging: commands run |
| Windows Defender > Operational | 1116 / 1117 | Malware detected / action taken |
| Windows Defender > Operational | 5001 | Real-time protection turned off |
| Windows Defender > Operational | 5007 | Defender settings changed, such as an exclusion added |
| TaskScheduler > Operational | 106 / 140 / 141 | Task registered / updated / deleted |
| TerminalServices-LocalSessionManager > Operational | 21 / 24 / 25 | Remote Desktop logon / disconnect / reconnect |
| TerminalServices-RemoteConnectionManager > Operational | 1149 | Remote Desktop network authentication succeeded |
| Windows Firewall With Advanced Security > Firewall | 2004 / 2006 | Firewall rule added / deleted |

**Make logs useful before you need them:** turn on process creation auditing with command lines, PowerShell script block logging, and a larger Security log size (section 9). Many organizations also install **Sysmon** (free, from Microsoft Sysinternals) for much more detailed process, network and file events, and forward logs to a SIEM such as Microsoft Sentinel.

---

## 7. Where attackers hide (persistence)

Attackers want their code to survive a reboot, so they plant it in a small set of places that start things automatically; check each one below. The ATT&CK IDs link the technique to the [MITRE ATT&CK](https://attack.mitre.org/) knowledge base.

**Fastest way to see them all:** Microsoft's free **Autoruns** tool (Sysinternals, section 19) lists every autostart location in one window. Use **Options > Hide Microsoft Entries** and check anything unsigned or unfamiliar.

| Location | How to check | Suspicious signs | ATT&CK |
| --- | --- | --- | --- |
| Registry Run and RunOnce keys | `reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run` and the same for `RunOnce`, `HKCU`, and `HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | Paths in AppData, Temp, ProgramData or Public; random names; `powershell` or `cmd` commands | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| Startup folders | Win + R: `shell:startup` (current user) and `shell:common startup` (all users) | Any shortcut, script or .exe you don't recognize | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| Scheduled tasks | `schtasks /query /fo LIST /v` or Task Scheduler | New tasks, names imitating Windows or updaters, actions running scripts from user folders | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| Services | `sc query state= all`, `sc qc <name>`, or Services; Event ID 7045 | New services, executables outside System32 or Program Files, `cmd /c` or PowerShell in the path | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |
| New or changed accounts | `net user`, `net localgroup administrators`; Event IDs 4720, 4732 | Unknown accounts; accounts added to Administrators or Remote Desktop Users | [T1136.001](https://attack.mitre.org/techniques/T1136/001/), [T1098](https://attack.mitre.org/techniques/T1098/) |
| Winlogon | `reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"` | `Userinit` other than `C:\Windows\system32\userinit.exe,` or `Shell` other than `explorer.exe` | [T1547.004](https://attack.mitre.org/techniques/T1547/004/) |
| Image File Execution Options | `reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger` | A `Debugger` value set on a normal program | [T1546.012](https://attack.mitre.org/techniques/T1546/012/) |
| Accessibility tools | Check `sethc.exe`, `utilman.exe`, `osk.exe` in System32 with `certutil -hashfile` and the file's Digital Signatures tab | Replaced by `cmd.exe` so a shell opens at the login screen | [T1546.008](https://attack.mitre.org/techniques/T1546/008/) |
| WMI event subscriptions | PowerShell: `Get-CimInstance -Namespace root\subscription -ClassName __EventFilter` (repeat with `__EventConsumer` and `__FilterToConsumerBinding`) | Any entry you can't explain | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) |
| Logon scripts | `reg query HKCU\Environment /v UserInitMprLogonScript` | Any value present | [T1037.001](https://attack.mitre.org/techniques/T1037/001/) |
| Weakened defenses | `Get-MpPreference \| Select ExclusionPath,ExclusionProcess`; `Get-MpComputerStatus`; `netsh advfirewall show allprofiles`; Defender Event IDs 5001, 5007 | Exclusions for user folders, real-time protection off, firewall off | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) |
| Hidden shares | `net share` | `$` shares other than `C$`, `ADMIN$`, `IPC$` and printer shares | |

**Telling real system files from fakes:**

- **Location:** real `svchost.exe`, `lsass.exe`, `csrss.exe` and `services.exe` run from `C:\Windows\System32`. Check with `where` or the process's file location in Task Manager.
- **Spelling:** look for look-alikes such as `scvhost.exe`, `lsas.exe` or `svch0st.exe`.
- **Parent process:** `lsass.exe` and `services.exe` are started by `wininit.exe`; `svchost.exe` by `services.exe`. Anything else is suspicious.
- **Count:** there should be exactly one `lsass.exe`.
- **Signature:** right-click the file, choose **Properties > Digital Signatures**. Microsoft system files are signed by Microsoft.

---

## 8. Incident response playbook

When you suspect an incident, work through these steps in order: confirm, contain, collect, investigate, clean up, recover, and learn. Your organization's own incident response plan comes first if it has one; this is a general first-responder checklist for one Windows machine.

The current US standard, [NIST SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025), treats incident response as part of the six NIST Cybersecurity Framework 2.0 functions: Govern, Identify, Protect, Detect, Respond and Recover. The steps below sit mainly in Detect, Respond and Recover.

### The steps

1. **Confirm it's real (Detect)**
    - Note what triggered the alarm: an antivirus alert, a strange pop-up, a SIEM alert, a user report.
    - Record the time, the machine name (`hostname`) and the logged-on user (`whoami`, `query user`).
    - Check Windows Security > Protection history, or `Get-MpThreatDetection`.
2. **Report it**
    - Tell your manager or security team now, even if you're unsure. Give the facts you've recorded.
    - Don't discuss it over a channel the attacker may control, such as the affected machine's email.
3. **Contain**
    - Disconnect the network: unplug the cable, turn off Wi-Fi, or isolate the device with your security tool (for example, Microsoft Defender for Endpoint's Isolate device).
    - **Leave the machine powered on** unless ransomware is actively encrypting files and you can't isolate it.
    - If an account is compromised, reset its password and sign it out from a different, clean machine.
4. **Collect volatile evidence first** (it disappears on reboot). Save output to a USB drive, for example `E:\IR\`, with the commands in the next section.
5. **Collect logs and persistence information**
    - Export the Security, System and PowerShell Operational logs (`wevtutil epl`).
    - Record scheduled tasks, services, Run keys, startup folders and accounts (section 7).
    - Hash suspicious files (`certutil -hashfile <file> SHA256`) instead of opening them.
6. **Investigate**
    - Build a timeline: first suspicious event, how they got in, what they ran, what they touched.
    - Use Event IDs from section 6: 4624 and 4625 (logons), 4720 and 4732 (accounts), 7045 and 4697 (services), 4698 (tasks), 4688 and 4104 (what ran), 1102 (log cleared).
    - Check network connections against the processes that own them.
    - Look up suspicious hashes, domains and IP addresses with your security team or threat intelligence tools.
7. **Eradicate** (only after evidence is saved and with approval)
    - Remove persistence: disable tasks and services, delete Run key values (export first), remove backdoor accounts.
    - Kill malicious processes and quarantine files with Defender.
    - Run a full Defender scan with updated definitions. Seriously compromised machines are usually rebuilt from a known-good image rather than cleaned.
8. **Recover**
    - Restore from clean backups, apply all updates, and reset passwords for affected accounts.
    - Reconnect to the network and monitor closely for days afterwards.
9. **Learn (lessons learned)**
    - Write up what happened, the timeline, what worked and what didn't.
    - Fix the root cause: missing patch, weak password, missing MFA, logging gaps.

### Quick evidence collection

Open Command Prompt **as administrator**, plug in a USB drive (here `E:`; change the letter to match yours), and run these in order: the most volatile come first.

```bat
mkdir E:\IR
echo %date% %time% > E:\IR\00_time.txt
hostname > E:\IR\01_host.txt & whoami /all >> E:\IR\01_host.txt
query user > E:\IR\02_sessions.txt
netstat -anob > E:\IR\03_netstat.txt
tasklist /v > E:\IR\04_tasklist.txt
tasklist /svc > E:\IR\05_tasklist_svc.txt
ipconfig /all > E:\IR\06_ipconfig.txt
ipconfig /displaydns > E:\IR\07_dnscache.txt
arp -a > E:\IR\08_arp.txt
net session > E:\IR\09_net_session.txt
net use > E:\IR\10_net_use.txt
net share > E:\IR\11_shares.txt
net user > E:\IR\12_users.txt
net localgroup administrators > E:\IR\13_admins.txt
schtasks /query /fo LIST /v > E:\IR\14_tasks.txt
sc query state= all > E:\IR\15_services.txt
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run > E:\IR\16_run_keys.txt
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run >> E:\IR\16_run_keys.txt
systeminfo > E:\IR\17_systeminfo.txt
wevtutil epl Security E:\IR\Security.evtx
wevtutil epl System E:\IR\System.evtx
wevtutil epl "Microsoft-Windows-PowerShell/Operational" E:\IR\PowerShell.evtx
```

In PowerShell (as administrator), also save the process command lines:

```powershell
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,CommandLine | Export-Csv E:\IR\18_processes.csv -NoTypeInformation
```

Full memory capture needs a dedicated tool and training; leave it to your security team or an incident response provider.

### Evidence log

Keep a running log like this, in a notebook or a file on the USB drive:

| Time (with time zone) | Who | Action or finding | Command or tool | Output file |
| --- | --- | --- | --- | --- |
| 2026-12-23 14:05 PST | (your name) | Alert: Defender found Trojan in Downloads | Windows Security | Screenshot 01 |
| 2026-12-23 14:08 PST | (your name) | Unplugged network cable | | |
| 2026-12-23 14:10 PST | (your name) | Saved network connections | `netstat -anob` | `03_netstat.txt` |

### Common scenarios: first moves

| Scenario | Signs | First moves |
| --- | --- | --- |
| Ransomware | Files renamed with a new extension, ransom note, very high disk use, shadow copies deleted (`vssadmin delete shadows` in process logs) | Isolate immediately, keep powered on, report, don't pay or contact the attacker yourself; check `vssadmin list shadows` and offline backups for recovery |
| Phishing click or attachment opened | User clicked a link or enabled macros | Isolate, reset the user's password from a clean machine, check processes started by Word or Excel and Run keys |
| Brute force or password spraying | Many 4625 events, then a 4624 | Find the source IP in the events, check logon type, reset the account, enable lockout and MFA |
| Suspicious new admin account | 4720 and 4732 events | Record details, disable (don't delete) the account, find the logon that created it |
| Unknown process or high CPU | A process with an odd name or location, often cryptomining | Note PID, path and command line, hash the file, check its network connections, then quarantine |
| Antivirus turned off | Defender Event 5001 or 5007, exclusions added | Treat as active compromise: isolate, record exclusions, re-enable protection after collecting evidence |

**Who to report to:** your internal security team first. In the US, incidents can also be reported to [CISA](https://www.cisa.gov/report) (1-844-729-2472); in Canada, to the [Canadian Centre for Cyber Security](https://portal-portail.cyber.gc.ca/report) or contact@cyber.gc.ca. Report crimes or threats to life to local police (911).

---

## 9. Hardening checklist

Most incidents start with a missing update, a weak or reused password, or too many admin rights; tick these off before trouble starts, so that when it does, the logs are there to investigate.

**Accounts and access**

- [ ] Everyday work uses a standard account; admin rights only when needed
- [ ] Built-in Guest account disabled; built-in Administrator renamed or disabled where policy allows
- [ ] Strong passwords and account lockout set (`secpol.msc` > Account Policies; check with `net accounts`)
- [ ] Multi-factor authentication on every account that supports it
- [ ] Unique local admin passwords on every machine (Windows LAPS in domains)
- [ ] Remote Desktop off unless needed; if on, limited to named users, behind a VPN, with Network Level Authentication
- [ ] Review members of Administrators and Remote Desktop Users regularly

**System protection**

- [ ] Windows Update on and current (`Get-HotFix` to check)
- [ ] Microsoft Defender real-time protection, cloud protection and tamper protection on
- [ ] No unexplained Defender exclusions
- [ ] Windows Defender Firewall on for all profiles (`netsh advfirewall show allprofiles`)
- [ ] UAC at Notify for apps or Always notify
- [ ] BitLocker drive encryption on, recovery key stored safely
- [ ] Unused software, services and shares removed
- [ ] SMBv1 disabled (check with `Get-SmbServerConfiguration | Select EnableSMB1Protocol` in PowerShell)
- [ ] Office macros from the internet blocked

**Logging (so you can investigate later)**

- [ ] Audit policy covers logon, account management, process creation and policy change (`auditpol /get /category:*`)
- [ ] Command lines recorded in Event 4688 (Group Policy: Administrative Templates > System > Audit Process Creation > Include command line in process creation events)
- [ ] PowerShell script block logging on (Group Policy: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging)
- [ ] Security log size increased from the default so events aren't overwritten within days
- [ ] Logs forwarded to a central place or SIEM such as Microsoft Sentinel; consider Sysmon for detail
- [ ] Clocks synchronized on all machines so timelines line up

**Backup and recovery**

- [ ] Regular backups, with at least one copy offline or immutable so ransomware can't reach it
- [ ] Restores tested
- [ ] Incident response plan written, with contacts, and practised

Microsoft publishes recommended settings as [Windows security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines); the Center for Internet Security publishes free [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks).

---

## 10. Windows internals for security work

Experts reason about attacks in terms of processes, tokens, privileges and permissions; this section explains those building blocks.

### Architecture

| Concept | What it is | Why it matters |
| --- | --- | --- |
| User mode vs kernel mode | Apps run in user mode with limited access; the kernel (`ntoskrnl.exe`) and drivers run in kernel mode with full access | A malicious driver (rootkit) controls everything; that's why driver signing, Secure Boot and Memory integrity exist |
| Process | A running program with its own memory, at least one thread, and an access token | Investigations revolve around processes: path, parent, command line, user |
| Thread | The unit that actually runs code inside a process | Code injection creates threads inside other processes |
| Handle | A reference a process holds to an object (file, registry key, another process) | A handle to `lsass.exe` with read access can mean credential theft |
| DLL | A shared code library loaded into processes | DLL hijacking plants a malicious DLL where a program looks first |
| Service | A background program managed by the Service Control Manager (`services.exe`) | Common persistence; runs without a user logged on |
| Session | Session 0 holds services and system processes; each logged-on user gets session 1, 2, and so on | A user-facing program in session 0, or a service in a user session, is unusual |

### Identities: SIDs, tokens and integrity levels

Every user, group and computer has a **Security Identifier (SID)**. Windows uses SIDs, not names, to decide access, so renaming an account doesn't change its rights. Check your own with `whoami /user` and `whoami /groups`.

| Well-known SID | Meaning |
| --- | --- |
| `S-1-5-18` | Local System (SYSTEM) |
| `S-1-5-19` | Local Service |
| `S-1-5-20` | Network Service |
| `S-1-5-32-544` | Builtin Administrators group |
| `S-1-5-32-545` | Builtin Users group |
| `S-1-5-32-555` | Remote Desktop Users group |
| `S-1-1-0` | Everyone |
| `S-1-5-11` | Authenticated Users |
| `...-500` (RID 500) | The built-in Administrator account (even if renamed) |
| `...-501` | The built-in Guest account |
| `...-502` | `krbtgt`, the Kerberos service account in a domain |
| `...-512` / `...-518` / `...-519` | Domain Admins / Schema Admins / Enterprise Admins |

When you log on, Windows creates an **access token** holding your SID, group SIDs, privileges and **integrity level**. Every process you start inherits a copy.

| Integrity level | Typical use |
| --- | --- |
| Low | Sandboxed processes such as some browser components |
| Medium | Normal user programs, and administrators before UAC elevation |
| High | Elevated (Run as administrator) programs |
| System | Services and core Windows processes |

A process at a lower integrity level can't write to objects at a higher level. UAC elevation moves a process from Medium to High.

### Privileges to watch

Privileges are powers granted to an account beyond file permissions. List yours with `whoami /priv`.

| Privilege | Allows | Why attackers want it |
| --- | --- | --- |
| `SeDebugPrivilege` | Open and read any process, including `lsass.exe` | Credential theft from memory |
| `SeImpersonatePrivilege` | Act as another user's token | Service accounts with it are a common path to SYSTEM |
| `SeBackupPrivilege` / `SeRestorePrivilege` | Read or write any file regardless of permissions | Copying registry hives or the AD database |
| `SeTakeOwnershipPrivilege` | Take ownership of any object | Then change its permissions |
| `SeLoadDriverPrivilege` | Load kernel drivers | Loading a vulnerable or malicious driver |

### Permissions in depth

Every securable object has a **security descriptor** with an owner, a **DACL** (who is allowed or denied what) and a **SACL** (which access attempts are audited into the Security log). Each DACL entry is an **ACE**. Explicit Deny ACEs are checked before Allow. Auditing file access (Event ID 4663) requires both the audit policy and a SACL on the object.

---

## 11. Know normal: core Windows processes

Attackers name malware after real Windows processes, so experts memorize what the real ones look like; anything that breaks these patterns deserves a look. Check with Task Manager's **Details** tab (add the Command line column), Process Explorer, or `Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine`.

| Process | Normal parent | Instances | Path | Runs as | Red flags |
| --- | --- | --- | --- | --- | --- |
| System | None (PID 4) | 1 | Kernel (`ntoskrnl.exe`) | SYSTEM | PID other than 4 |
| `smss.exe` | System | 1 master (child copies exit) | `C:\Windows\System32` | SYSTEM | More than one lingering instance |
| `csrss.exe` | `smss.exe` child copy, which exits (shows no parent) | 1 per session | `C:\Windows\System32` | SYSTEM | Wrong path, misspelling, a visible parent |
| `wininit.exe` | `smss.exe` child copy, which exits | 1 | `C:\Windows\System32` | SYSTEM | More than one |
| `winlogon.exe` | `smss.exe` child copy, which exits | 1 per interactive session | `C:\Windows\System32` | SYSTEM | Unusual `Shell` or `Userinit` registry values |
| `services.exe` | `wininit.exe` | 1 | `C:\Windows\System32` | SYSTEM | Any other parent or count |
| `lsass.exe` | `wininit.exe` | 1 | `C:\Windows\System32` | SYSTEM | More than one, wrong parent, child processes, other processes opening it |
| `lsaiso.exe` | `wininit.exe` | 0 or 1 | `C:\Windows\System32` | SYSTEM | Only present when Credential Guard is on |
| `svchost.exe` | `services.exe` | Many | `C:\Windows\System32` (or SysWOW64) | SYSTEM, LOCAL SERVICE, NETWORK SERVICE or the user | Any other parent, missing `-k` argument, wrong path |
| `RuntimeBroker.exe`, `taskhostw.exe` | `svchost.exe` | Several | `C:\Windows\System32` | Logged-on user | Other parents or paths |
| `explorer.exe` | `userinit.exe`, which exits (shows no parent) | 1 per logged-on user | `C:\Windows` | Logged-on user | Outbound network connections to unknown addresses, odd children |

**Other suspicious parent-child pairs:** Office apps, PDF readers, browsers or `w3wp.exe` (IIS web server) launching `cmd.exe`, `powershell.exe`, `mshta.exe`, `wscript.exe` or `rundll32.exe`.

---

## 12. Boot process and startup security

Understanding the boot chain explains where Secure Boot, the TPM and antimalware fit, and where bootkits and rootkits try to hide.

1. **UEFI firmware** starts and runs hardware checks.
2. **Secure Boot** verifies that the boot loader is signed by a trusted authority.
3. **Windows Boot Manager** (`bootmgfw.efi`) reads the Boot Configuration Data (BCD; view with `bcdedit`).
4. **Windows OS Loader** (`winload.efi`) loads the kernel, boot drivers and the **Early Launch Antimalware (ELAM)** driver, which checks other drivers before they load.
5. **Kernel** (`ntoskrnl.exe`) initializes and starts `smss.exe`.
6. `smss.exe` starts `csrss.exe`, `wininit.exe` (session 0) and `winlogon.exe` (user session).
7. `wininit.exe` starts `services.exe` (services) and `lsass.exe` (security and logons).
8. At logon, `winlogon.exe` shows LogonUI, `lsass.exe` checks credentials, and `userinit.exe` starts `explorer.exe` and logon scripts.

**Measured Boot** records each step into the TPM so the device's health can be checked remotely. Older BIOS systems use the MBR, `bootmgr` and `winload.exe` instead of UEFI files, with no Secure Boot.

**Safe Mode** loads minimal drivers and services (useful for removing stubborn malware). Ransomware sometimes forces Safe Mode with `bcdedit` to avoid security software, and disables recovery with `bcdedit /set {default} recoveryenabled no`. Treat unexplained `bcdedit` changes as suspicious.

---

## 13. Registry for investigators

The registry records far more than settings: which programs ran, which folders and files were opened, and which USB devices were connected.

### Hive files on disk

| Hive | File | Contains |
| --- | --- | --- |
| HKLM\SAM | `C:\Windows\System32\config\SAM` | Local accounts and their password hashes |
| HKLM\SECURITY | `C:\Windows\System32\config\SECURITY` | Security policy, cached domain logons, LSA secrets |
| HKLM\SOFTWARE | `C:\Windows\System32\config\SOFTWARE` | Installed software, computer-wide settings |
| HKLM\SYSTEM | `C:\Windows\System32\config\SYSTEM` | Services, drivers, devices, computer name, time zone |
| HKU\.DEFAULT | `C:\Windows\System32\config\DEFAULT` | Default profile settings |
| HKCU (per user) | `C:\Users\<name>\NTUSER.DAT` | That user's settings and activity |
| HKCU\Software\Classes | `C:\Users\<name>\AppData\Local\Microsoft\Windows\UsrClass.dat` | File associations, ShellBags |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | Programs present or run, with SHA1 hashes |

Hive files are locked while Windows runs; forensic tools collect them from a disk image or via shadow copies. `CurrentControlSet` exists only on a live system; offline, check `SYSTEM\Select` to find which `ControlSet00x` was current.

### Keys that answer investigation questions

| Question | Key | Notes |
| --- | --- | --- |
| What programs did the user launch from the desktop? | `NTUSER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist` | Names are ROT13-encoded; includes run counts and last run time |
| What did they type in the Run box? | `NTUSER\...\Explorer\RunMRU` | Most recent first |
| What paths did they type in File Explorer? | `NTUSER\...\Explorer\TypedPaths` | |
| What files did they open recently? | `NTUSER\...\Explorer\RecentDocs` | Grouped by extension |
| What folders did they browse? | ShellBags: `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` and `Bags` | Survives even after the folder is deleted |
| Which programs existed or ran? | ShimCache: `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | Proves a file existed; not proof of execution on Windows 10 and later |
| When did each user last run a program? | BAM: `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` | Windows 10 1709 and later |
| Which USB storage devices were connected? | `SYSTEM\CurrentControlSet\Enum\USBSTOR` and `SYSTEM\MountedDevices` | Vendor, product, serial number, drive letter |
| Which networks has it joined? | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles` | Network names, first and last connected |
| What is the computer name and time zone? | `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`, `...\Control\TimeZoneInformation` | Time zone matters for every timeline |
| What starts automatically? | Run keys, Services, Winlogon, IFEO (section 7) | |

---

## 14. Forensic artifacts

Windows leaves traces of almost everything a user or attacker does; knowing where they are lets you prove what ran, what was opened and what was deleted.

| Artifact | Location | Proves |
| --- | --- | --- |
| Prefetch | `C:\Windows\Prefetch\*.pf` | A program ran: run count and up to 8 last run times. Often disabled on Windows Server |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve` | Programs present or run, with SHA1 hash and path |
| ShimCache, BAM, UserAssist | Registry (section 13) | Program presence and execution |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | Per-app resource and network usage for roughly the last month or two; useful for data theft |
| LNK (shortcut) files | `C:\Users\<name>\AppData\Roaming\Microsoft\Windows\Recent` | Files and folders opened, with original path and times, even from USB or network drives |
| Jump Lists | `...\Recent\AutomaticDestinations` and `CustomDestinations` | Files opened per application |
| Recycle Bin | `C:\$Recycle.Bin\<SID>\` | `$I` files hold original path and deletion time; `$R` files hold the content |
| Master File Table | `$MFT` (NTFS metadata) | Every file's names and timestamps, including recently deleted ones |
| USN Journal | `$Extend\$UsnJrnl:$J` | A log of file creations, renames and deletions |
| Event logs | `C:\Windows\System32\winevt\Logs\*.evtx` | Logons, services, tasks, PowerShell (section 6) |
| Scheduled task files | `C:\Windows\System32\Tasks` | Full XML definition of every task |
| PowerShell history | `C:\Users\<name>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | Commands typed in interactive PowerShell |
| Defender logs and quarantine | `C:\ProgramData\Microsoft\Windows Defender\Support` and `...\Quarantine` | Detections and quarantined files, even if the event log was cleared |
| Browser history | For example `C:\Users\<name>\AppData\Local\Microsoft\Edge\User Data\Default\History` | Sites visited and downloads (SQLite database) |
| Thumbnail cache | `C:\Users\<name>\AppData\Local\Microsoft\Windows\Explorer\thumbcache_*.db` | Pictures that were viewed, even if deleted |
| Hosts file | `C:\Windows\System32\drivers\etc\hosts` | Malware sometimes redirects or blocks security sites here |

**Timestamps:** NTFS stores times in UTC; convert carefully when building a timeline. Attackers can change file timestamps ("timestomping"), so compare `$MFT` attributes and the USN Journal.

**Collection:** incident responders typically image disks and memory and parse artifacts with dedicated DFIR tools. Use only tools approved by your organization, downloaded from their official sources.

---

## 15. Networking and remote access

Most Windows attacks travel over a handful of protocols; knowing the ports and their logs is essential for both hardening and hunting.

| Port | Protocol | Used for |
| --- | --- | --- |
| 53 | DNS | Name resolution; domain controllers usually run DNS |
| 67 / 68 | DHCP | Automatic IP addresses |
| 88 | Kerberos | Domain authentication |
| 123 | NTP | Time sync (Kerberos fails if clocks differ by more than 5 minutes by default) |
| 135 | RPC Endpoint Mapper | Remote management, WMI, many services |
| 137–139 | NetBIOS | Legacy name resolution and file sharing |
| 389 / 636 | LDAP / LDAPS | Directory queries to domain controllers |
| 445 | SMB | File shares, admin shares, remote service creation |
| 464 | Kerberos password change | |
| 3268 / 3269 | Global Catalog | Forest-wide directory searches |
| 3389 | RDP | Remote Desktop |
| 5985 / 5986 | WinRM (HTTP / HTTPS) | PowerShell remoting and remote management |
| 5355 | LLMNR | Multicast name resolution (a common poisoning target) |

**Hardening and hunting notes:**

- **SMB:** disable SMBv1, require SMB signing, and never expose 445 to the internet. Remote service creation over SMB (Event ID 7045 with odd names, `PSEXESVC`) is a classic lateral movement sign.
- **RDP:** require Network Level Authentication, restrict who can log on, use a VPN or gateway, and watch for logon type 10 and many 4625 failures.
- **WinRM / PowerShell remoting:** check the `Microsoft-Windows-WinRM/Operational` log and the remote host's PowerShell logs.
- **LLMNR and NetBIOS name resolution:** attackers on the local network answer these broadcasts to capture password hashes. Turn off multicast name resolution by Group Policy and disable NetBIOS over TCP/IP where possible.
- **Useful commands:** `Test-NetConnection <host> -Port 445`, `Resolve-DnsName <name>`, `Get-NetIPConfiguration`, `Get-NetTCPConnection`, `netsh advfirewall`.

---

## 16. Active Directory fundamentals and attacks to detect

Most organizations run Active Directory (AD), and most serious Windows breaches end with an attacker controlling it; defenders need the vocabulary and the detection points.

### Building blocks

| Term | Meaning |
| --- | --- |
| Domain | A group of users, computers and policies managed together (for example `corp.example.com`) |
| Tree / Forest | Domains sharing a namespace / the top-level security boundary containing one or more trees |
| Domain controller (DC) | Server holding the AD database (`C:\Windows\NTDS\ntds.dit`) and handling logons |
| Organizational Unit (OU) | A folder for organizing objects and applying Group Policy |
| Group Policy Object (GPO) | Settings pushed to users and computers; applied in the order Local, Site, Domain, OU |
| SYSVOL / NETLOGON | Shares on DCs holding policies and logon scripts |
| FSMO roles | Five special DC roles: Schema Master, Domain Naming Master, RID Master, PDC Emulator, Infrastructure Master |
| Global Catalog | A partial copy of every object in the forest for fast searches |

### Authentication

- **Kerberos** (default in domains): the user gets a Ticket Granting Ticket (TGT) from the DC's Key Distribution Center (Event ID 4768), then service tickets for each service (4769). The `krbtgt` account's key signs every TGT.
- **NTLM** (legacy fallback): challenge-response using the password hash (Event ID 4776). Weaker; restrict and audit it.

### Privileged groups to guard

Domain Admins, Enterprise Admins, Schema Admins, the domain's Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins and Group Policy Creator Owners. Membership changes appear as Event IDs 4728, 4732 and 4756. Put admin accounts in the **Protected Users** group and use separate admin accounts on dedicated admin workstations.

### Common attacks and where they show up

| Attack | What happens | Detection | Key defenses |
| --- | --- | --- | --- |
| Password spraying | One or two common passwords tried against many accounts | Many 4625 / 4771 failures across many accounts from one source | MFA, smart lockout, banned passwords |
| Kerberoasting | Service tickets requested for accounts with SPNs, then cracked offline | Unusual volume of 4769, especially with RC4 encryption (type `0x17`) | Long random service account passwords, group Managed Service Accounts, AES only |
| AS-REP roasting | Accounts without Kerberos pre-authentication are asked for crackable data | 4768 with pre-authentication type 0 | Require pre-authentication on every account |
| Pass-the-hash | A stolen NTLM hash used instead of a password | NTLM logons (4624 type 3, or type 9) from unusual sources | Windows LAPS, Credential Guard, restrict admin logons |
| Pass-the-ticket / Golden Ticket | Stolen or forged Kerberos tickets | Service tickets (4769) without a matching TGT request, odd ticket lifetimes | Protect DCs; reset `krbtgt` twice after compromise |
| DCSync | An account pretends to be a DC and requests password data | 4662 on the domain object with replication rights GUIDs `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` / `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` from a non-DC account | Limit replication rights; monitor them |
| AD database theft | `ntds.dit` copied from a DC, often via shadow copies | `vssadmin` or `ntdsutil` on a DC, access to `ntds.dit` | Tier 0 isolation for DCs |
| Malicious GPO change | A GPO edited to push malware or tasks | 5136 (directory object modified) on GPO objects | Restrict GPO editing; monitor SYSVOL |

---

## 17. Credentials and authentication

Credential theft is how a single infected PC becomes a whole-network breach; know where Windows keeps secrets and how it protects them.

| Where | What it holds |
| --- | --- |
| `lsass.exe` memory | Credentials of logged-on users for single sign-on |
| SAM hive | Local account password hashes (NT hashes) |
| SECURITY hive | Cached domain logons (for offline logon) and LSA secrets such as service account passwords |
| `ntds.dit` (domain controllers) | Password hashes for every domain account |
| Credential Manager / DPAPI | Saved passwords for websites, apps and network shares, encrypted per user |

**Protections:**

- **Credential Guard** isolates NTLM hashes, Kerberos TGTs and stored domain credentials in a virtualization-protected process (`LSAIso.exe`) that the rest of Windows can't read. It doesn't protect local accounts or stop keyloggers.
- **LSA protection** (`RunAsPPL`) runs `lsass.exe` as a protected process so unsigned code can't load into or read it. It's enabled by default on new Windows 11 24H2 installs; manage it under **Device security > Core isolation**.
- **Protected Users group:** members can't use NTLM, weak Kerberos encryption or cached credentials.
- **Windows Hello for Business** and passkeys replace reusable passwords.
- **Disable legacy protocols:** NTLMv1, WDigest plaintext caching (`UseLogonCredential` should be 0 or absent), LM hashes.

**Signs of credential theft:** processes opening `lsass.exe` with read access (Sysmon Event ID 10), memory dumps of `lsass.exe` (for example `rundll32` with `comsvcs.dll` and `MiniDump` in the command line, or `procdump` targeting lsass), copies of SAM, SECURITY or SYSTEM hives (`reg save HKLM\SAM`), and ASR or Defender alerts about credential stealing.

---

## 18. Advanced defensive features

These are the enterprise controls a Windows security expert deploys and tunes. Most are managed by Group Policy, Microsoft Intune or Microsoft Defender for Endpoint.

| Feature | What it does |
| --- | --- |
| Microsoft Defender for Endpoint (EDR) | Behavior-based detection, device isolation, live response, and advanced hunting with KQL |
| Attack surface reduction (ASR) rules | Block risky behaviors such as Office apps creating child processes, credential stealing from LSASS, and executable content from email. Modes: Not configured, Block, Audit, Warn. Test in Audit first |
| App Control for Business (formerly WDAC) | Allow-lists which drivers and apps may run. Microsoft's preferred application control |
| AppLocker | Older allow-listing by path, publisher or hash, managed by Group Policy. Still works, but Microsoft recommends App Control for Business |
| Smart App Control | Consumer Windows 11 app control based on reputation; once turned off it can't be turned back on without resetting Windows |
| Credential Guard and LSA protection | Protect credentials in memory (section 17) |
| Windows LAPS | Gives every machine a unique, rotating local admin password, backed up to Microsoft Entra ID or Active Directory. Built into Windows; legacy Microsoft LAPS is deprecated on Windows 11 23H2 and later |
| Tamper protection | Stops malware and unauthorized users from turning off Defender |
| Network protection | Blocks connections to malicious domains and IP addresses from any app |
| Controlled folder access | Ransomware protection for chosen folders |
| AMSI (Antimalware Scan Interface) | Lets antivirus inspect PowerShell, VBScript, JScript and Office macro code in memory after it's decoded |
| BitLocker, Secure Boot, Memory integrity | Protect data at rest, the boot chain and the kernel (section 2) |
| Windows Sandbox | A disposable desktop for opening suspicious files safely (Pro and Enterprise) |
| Privileged access workstations and tiering | Admins use separate hardened machines and accounts for domain controllers, servers and workstations |

### PowerShell security

- **Execution policy is not a security boundary.** It prevents accidental script runs, nothing more.
- **Constrained Language Mode** blocks dangerous language features; it's enforced through App Control for Business or AppLocker. Check with `$ExecutionContext.SessionState.LanguageMode`.
- **Logging:** module logging (Event ID 4103), script block logging (4104) and transcription (text files of every session). Turn on all three by Group Policy.
- **Remove PowerShell 2.0,** which bypasses modern logging and AMSI: `Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root` (Admin, changes system). It has already been removed from recent Windows releases.
- **Just Enough Administration (JEA)** limits which commands an admin can run through PowerShell remoting.

---

## 19. Living off the land and the expert toolkit

Attackers increasingly use tools already built into Windows ("living off the land") so their activity blends in; defenders need to know which built-in binaries to watch and which trusted tools to investigate with.

### Built-in binaries often abused (LOLBins)

| Binary | Legitimate use | Suspicious when you see |
| --- | --- | --- |
| `powershell.exe` | Administration and scripting | `-enc`, `-w hidden`, `-nop`, `IEX`, `DownloadString`, launched by Office or a browser |
| `cmd.exe` | Command shell | Launched by Office, a web server or a service; long chained commands |
| `certutil.exe` | Certificate management | `-urlcache` or `-split -f` with a URL (downloading), `-decode` |
| `mshta.exe` | Runs HTML applications | Running a remote URL or inline script |
| `rundll32.exe` | Runs functions inside DLLs | DLLs from user folders, no arguments, `comsvcs.dll MiniDump` |
| `regsvr32.exe` | Registers DLLs | `/i:` with a URL and `scrobj.dll` |
| `bitsadmin.exe` | Background transfers | Creating jobs that download files |
| `wmic.exe` | WMI queries (deprecated) | `process call create`, `/node:` remote execution, `shadowcopy delete` |
| `wscript.exe` / `cscript.exe` | Run VBScript and JScript | Scripts from email attachments, Downloads or Temp |
| `msbuild.exe`, `installutil.exe` | Developer tools | On machines without developers; running project files from user folders |
| `schtasks.exe`, `sc.exe` | Task and service management | Creating tasks or services that run from user folders or encoded commands |
| `net.exe` | Account and share management | `net user /add`, `net localgroup administrators <user> /add` |
| `vssadmin.exe`, `wbadmin.exe`, `bcdedit.exe` | Backup and boot configuration | Deleting shadow copies or backups, disabling recovery (ransomware) |
| `wevtutil.exe` | Event log management | `cl` (clearing logs) |

The community-maintained [LOLBAS project](https://lolbas-project.github.io) documents these binaries, with detection notes. App Control for Business can block the ones your organization doesn't need.

### Microsoft Sysinternals toolkit

| Tool | Use |
| --- | --- |
| Process Explorer | Advanced Task Manager: process tree, signatures, DLLs, handles, VirusTotal lookups |
| Process Monitor | Live file, registry, network and process activity |
| Autoruns / autorunsc | Every autostart location; hide signed Microsoft entries to see the rest |
| TCPView | Live network connections per process |
| Sigcheck | File signatures, versions and hashes; find unsigned files |
| Strings | Readable text inside binaries |
| Sysmon | Detailed security event logging (below) |
| AccessChk | Effective permissions on files, services and registry keys |
| Handle, ListDLLs | Open handles and loaded DLLs per process |
| PsExec | Remote command execution for admins; also abused by attackers (look for the `PSEXESVC` service) |
| PsLoggedOn, LogonSessions | Who is logged on, locally and remotely |

### Sysmon Event IDs

Sysmon writes to `Applications and Services Logs > Microsoft > Windows > Sysmon > Operational`. It needs a configuration file to filter noise.

| Event ID | Records |
| --- | --- |
| 1 | Process creation, with full command line, hashes and parent |
| 2 | A file's creation time changed (timestomping) |
| 3 | Network connection |
| 5 | Process terminated |
| 6 | Driver loaded |
| 7 | Image (DLL) loaded |
| 8 | CreateRemoteThread (code injection) |
| 10 | Process access (for example, something opening `lsass.exe`) |
| 11 | File created |
| 12 / 13 / 14 | Registry key or value created, set or renamed |
| 15 | Alternate Data Stream created |
| 17 / 18 | Named pipe created / connected |
| 19 / 20 / 21 | WMI event filter, consumer and binding (WMI persistence) |
| 22 | DNS query |
| 23 / 26 | File deleted (archived / logged) |
| 25 | Process tampering (for example, process hollowing) |

---

## 20. Links and further learning

All links below are official or well-established sources. **Download tools only from these official pages**; never from mirrors, forums or "free download" sites, and don't install third-party add-ons or scripts you haven't reviewed.

### Microsoft documentation

| Resource | What it covers |
| --- | --- |
| [Microsoft Security Update Guide (MSRC)](https://msrc.microsoft.com/update-guide) | Official list of Microsoft vulnerabilities (CVEs) and their security updates (KBs); search by CVE or KB number. Updates normally ship on Patch Tuesday, the second Tuesday of each month ([FAQ](https://www.microsoft.com/en-us/msrc/faqs-security-update-guide)) |
| [Windows Commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands) | Official reference for every built-in command |
| [PowerShell documentation](https://learn.microsoft.com/en-us/powershell/) | Learning PowerShell and cmdlet reference |
| [Event 4624: account logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) | Every field and logon type explained |
| [Event 4625: account failed to log on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) | Failure reasons and status codes |
| [Audit Logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-logon) | Logon auditing and its events |
| [Event types](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-types) | Error, Warning, Information, Success Audit, Failure Audit |
| [Windows Registry for advanced users](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/windows-registry-advanced-users) | Root keys, value types, backup and editing |
| [System Configuration utility](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/system-configuration-utility-troubleshoot-configuration-errors) | Diagnostic and selective startup |
| [Windows security baselines](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines) | Microsoft's recommended security settings |
| [Windows Update FAQ](https://support.microsoft.com/en-us/windows/windows-update-faq-8a903416-6f45-0718-f5c7-375e92dddeb2) | How updates, restarts and postponing work |
| [Configure Windows Firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure) | Rule types, Group Policy and best practices |
| [SmartScreen FAQ](https://feedback.smartscreen.microsoft.com/smartscreenfaq.aspx) | How SmartScreen works, its warnings, and reporting sites |
| [BitLocker overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/) | Encryption, TPM, startup keys, recovery, requirements |
| [Volume Shadow Copy Service](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service) | How shadow copies work |
| [Microsoft Sentinel documentation](https://learn.microsoft.com/en-us/azure/sentinel/) | Microsoft's cloud SIEM and SOAR |
| [Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) | Every ASR rule, its GUID and behavior |
| [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/) | How Credential Guard protects secrets, and its requirements |
| [Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection) | Running LSASS as a protected process |
| [App Control for Business and AppLocker overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview) | Choosing and deploying application control |
| [Windows LAPS overview](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview) | Managing local administrator passwords |
| [Best practices for securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory) | Reducing AD attack surface, privileged groups, monitoring |
| [Securing privileged access](https://learn.microsoft.com/en-us/security/compass/overview) | Microsoft's strategy for protecting admin access |

### Microsoft Sysinternals (free, trusted tools)

| Tool | Use |
| --- | --- |
| [Sysinternals Utilities index](https://learn.microsoft.com/en-us/sysinternals/downloads/) | All tools, including the full Sysinternals Suite |
| [Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) | Every autostart location in one view; `autorunsc` is the command-line version |
| [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) | Detailed process, network and file logging to the event log |
| Process Explorer and TCPView (on the index page) | Advanced Task Manager, and live network connections per process |

### Incident response and threat knowledge

| Resource | What it covers |
| --- | --- |
| [NIST SP 800-61 Revision 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) | US incident response recommendations (April 2025) |
| [NIST Incident Response project](https://csrc.nist.gov/projects/incident-response) | Supporting resources for SP 800-61 |
| [MITRE ATT&CK](https://attack.mitre.org/) | Catalog of attacker techniques, with detection ideas |
| [LOLBAS project](https://lolbas-project.github.io) | Built-in Windows binaries attackers abuse, with detections |
| [Identifying and mitigating living off the land techniques](https://www.cyber.gov.au/advisory/identifying-and-mitigating-living-off-the-land-techniques) | Joint guidance from CISA, NSA, FBI and international partners |
| [CISA: report an incident](https://www.cisa.gov/report) | US reporting |
| [Canadian Centre for Cyber Security: report](https://portal-portail.cyber.gc.ca/report) | Canadian reporting |
| [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) | Free hardening guides |

### Practice

| Resource | What it covers |
| --- | --- |
| [TryHackMe: Windows Fundamentals 1](https://tryhackme.com/room/windowsfundamentals1xbx) | Desktop, file system, UAC, Control Panel, Task Manager |
| [TryHackMe: Windows Fundamentals 2](https://tryhackme.com/room/windowsfundamentals2x0x) | msconfig, Computer Management, msinfo32, resmon, cmd, registry |
| [TryHackMe: Windows Fundamentals 3](https://tryhackme.com/room/windowsfundamentals3xzx) | Windows Update, Windows Security, firewall, BitLocker, VSS |
| [TryHackMe: Advent of Cyber 2](https://tryhackme.com/room/adventofcyber2) | Day 23 covers Volume Shadow Copies hands-on |
| [TryHackMe: Windows Event Logs](https://tryhackme.com/room/windowseventlogs) | Event Viewer, wevtutil and Get-WinEvent hands-on |
| [SS64 Windows CMD reference](https://ss64.com/nt/) | A to Z of cmd commands with examples |
