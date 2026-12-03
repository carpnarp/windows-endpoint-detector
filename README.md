# Endpoint Defense: process, remote-access and data-theft detection for Windows

A host-based detector in Python plus PowerShell, with no third-party dependencies. It watches what is running, catches attempts to run code remotely, flags downloads that turn into remote access, and spots programs going after saved cards, logins, wallets and documents. It is measured on labeled data and red-teamed against its own blind spots.

Defensive and **read-only by default**. It never kills processes or changes settings. The only action that changes anything is `downloads --quarantine`, which moves files, is reversible, and only runs with the flag. Hardening is delivered as a commented-out script for the owner to review and run.

## What it does

| Command | Purpose | Example detections (MITRE ATT&CK) |
|---|---|---|
| `scan` | Snapshot of processes (with signature status and the file's original name), TCP connections and startup entries, scored by rules | Encoded or download-cradle PowerShell (T1059.001), LOLBin downloads (certutil, bitsadmin, mshta, regsvr32: T1105/T1218), Office spawning shells (T1566.001), WMI/WinRM/PsExec remote execution (T1047/T1021.006/T1569.002), reverse shells (T1059), masquerading and look-alike names (T1036.005), renamed system tools (T1036.003), remote-access tools such as AnyDesk, ngrok or plink tunnels (T1219/T1572), Tor and backdoor ports (T1090.003/T1571), persistence (T1547.001/T1053.005/T1543.003), defender tampering and log clearing (T1562/T1070), shadow-copy deletion (T1490), LSASS dumping (T1003) |
| `scan` (data theft) | Programs touching what infostealers take | Browser **Web Data (saved cards)**, Login Data, cookies, Firefox key4.db (T1555.003); crypto wallets (T1005); credential files and vaults (T1552.001); document sweeps and staging archives (T1005/T1560.001/T1074.001); uploads to Discord/Telegram webhooks, paste sites, rclone (T1567); keylogging APIs (T1056.001); screen capture (T1113); IPs disguised as decimal or hex (T1027) |
| `trace <pid>` / `trace --alerts` | Trace a process back to its source | Parent chain, children, external peers, the startup entries that launch it, its **download origin** (the Mark-of-the-Web host and referrer URL), and its SHA-256 |
| `downloads` | Download guard | Double extensions (`invoice.pdf.exe`, T1036.007), right-to-left override names (T1036.002), executables disguised as other file types (T1036.008), archives hiding scripts or password-protected archives, disk images that strip Mark-of-the-Web (T1553.005), remote-access installers, lure names (keygen, hack, executor). Optional reversible quarantine. |
| `datascan` | Where your sensitive data is exposed on disk | Luhn-checked card numbers (masked to the last 4 digits), private keys, AWS keys, plaintext passwords. Nothing leaves the machine. |
| `watch` | Beaconing | A process reconnecting to one outside address on a steady rhythm (T1071) |
| `audit` / `harden` | Posture | Defender, 12 attack-surface-reduction rules, network protection, RDP/WinRM/Remote Assistance, hidden file extensions, Windows Script Host, PowerShell logging, firewall, SMBv1. `harden` writes a script with every line commented out; ASR rules are added in **Audit mode**. |
| `eval` / `redteam` | Measurement | Labeled fixtures and evasive variants (below) |

```bash
py -m endpointdefense.cli scan
py -m endpointdefense.cli trace --alerts
py -m endpointdefense.cli downloads
py -m endpointdefense.cli eval
py -m endpointdefense.cli redteam
py -m pytest tests          # 15 tests
```

## Measured results

### Labeled fixtures (94 cases: 55 malicious, 39 benign)
These are text-only telemetry: command lines and process records. Payloads are harmless and IPs come from the documentation ranges. Nothing is executed.

| Alert threshold | Precision | Recall | False positives | Misses |
|---|---|---|---|---|
| 40 | 0.93 | 0.93 | 4 | 4 |
| **60 (default)** | **1.00** | **0.91** | **0** | **5** |
| 80 | 1.00 | 0.53 | 0 | 26 |

The 5 misses at 60 are documented limits, not bugs:
- **Environment-variable substring obfuscation** (`%comspec:~0,3%`). This needs real evaluation of the variable, not pattern matching.
- **Signed developer tools as hosts:** an MSBuild inline task, and reverse shells inside signed `node.exe` or `python.exe`. The command line looks ordinary, so catching these needs script content, AMSI or memory visibility.
- **A startup entry pointing into AppData\Roaming** stays review-level (55) by design. Spotify, Zoom and others autostart from there, so alerting would create false positives.

### Red-teaming the detector
I wrote 45 evasive variants of attacks the rules already caught, plus data-theft scenarios. Each variant keeps the attacker's goal but changes the syntax, and I wrote them **before** changing any rule.

| Batch | Variants | Evaded the alert threshold |
|---|---|---|
| Initial batch, **before** fixes | 45 | **35 (78%)** |
| Same batch, after fixes | 45 | 0 |
| "Unseen" batch, written **after** the fixes | 10 | 0 |

Gap classes the red-team found, and what fixed them:
1. **Parameter prefixes.** PowerShell, certutil, regsvr32 and msiexec accept `/` as well as `-` (`/enc`, `/urlcache`). Rules now accept either.
2. **Alternate transports.** WebDAV (`\\host@SSL\`) and UNC paths stood in for `http://`.
3. **Same action, different tool.** `Set-ItemProperty` instead of `reg add`, `New-Service`, `Register-ScheduledTask`, CIM shadow-copy deletion, the Defender policy registry, `wevtutil clear-log`, `New-LocalUser`, a padded comsvcs ordinal (`#+0000024`). Rules now describe the effect, not the tool.
4. **PowerShell semantics.** `curl` and `wget` are aliases for `Invoke-WebRequest`; IEX can be hidden behind `&(...)` or `.Invoke()`; FromBase64String can feed a ScriptBlock.
5. **Renamed remote-access tools.** AnyDesk renamed `chrome_update.exe` keeps its PE original name and signer, so those are checked too.
6. **Data theft had no coverage at all.** Rules were added for browser stores (including saved cards), wallets, credential files, document sweeps, staging, webhook and Telegram exfiltration, keylogging and screen capture.
7. **IP handling.** Python's `is_private` treats documentation ranges as internal, which silenced every network rule in testing, and IPv4-mapped IPv6 peers (`::ffff:x.x.x.x`) needed unwrapping. Both are now handled explicitly.

The data-theft rules caused 2 false positives on benign traps I planted with them: a password-protected archive kept inside Documents, and counting your own PDFs. Both rules were narrowed, and both traps stay in the suite.

**Caveat:** I wrote the unseen batch knowing the new rules, so 0/10 overstates how well the fixes generalize. An independent red-teamer, or a tool like Atomic Red Team running real techniques with Sysmon logging, is the real test.

### First run on a real Windows 10 machine
All read-only. Details are kept out of this repo for privacy; see `.gitignore`.

| Check | Result |
|---|---|
| Scan | 253 processes, 43 connections, 66 startup entries in 22 s. **0 alerts, 7 review items**, all traced to legitimate software: the scanner's own host shell, an unsigned desktop-app extension, two AI-agent gateways launched from the Startup folder, and app updaters. |
| Downloads guard | First pass: **141 rows of noise**. Python `.pyd` extension modules (49 files) counted as "executables disguised as other files", and unpacked app folders were listed DLL by DLL. After fixes: **15 items**. It flagged a "key generator" tool and a game-memory hacking tool, both common malware delivery routes. |
| Data scan | 3,268 files. First pass: **42 noisy files**, from card-shaped digit runs inside decimals and hashes, and `password = None` in library code. After fixes: **1**, a documentation example no pattern-based scanner can tell from a real password. No real cards or keys found. |
| Watch (45 s) | 1,233 samples, no beaconing. Two new outside peers, both from Windows itself. |
| Audit | Defender, tamper protection and firewall all on. Gaps: 0/12 ASR rules, network protection off, file extensions hidden, Windows Script Host enabled, PowerShell logging off. |

**Lesson:** the labeled set looked clean (precision 1.00), but real files exposed three false-positive sources that synthetic data never contained. Precision on synthetic data is not precision in the field.

## Limits
- **Visibility.** It uses snapshot polling with no kernel or ETW feed. Short-lived processes between snapshots, process injection, file-handle access (who actually opened the "Web Data" file) and parent-PID spoofing are invisible. Sysmon or Defender for Endpoint provide those signals, and `harden` recommends turning on PowerShell script-block logging.
- **Command-line rules can't evaluate code.** Anything decoded or built at runtime is a miss.
- **Signatures.** Valid signatures lower suspicion, and signed binaries can still be abused.
- **Fixtures are author-written.** Both the eval set and the red-team set share the author's blind spots.

## What I'd do differently
I'd start from real endpoint telemetry (Sysmon logs on a test VM running Atomic Red Team) instead of hand-written fixtures. And I'd run the tools on a real machine on day one: that's where the false positives were.
