# Up to Date — Forensic Challenge Writeup

**BackdoorCTF 2026 write-up** — played with team [3p1t0m3](https://ctftime.org/team/426943)

## TL;DR

The challenge combined a Notepad++ WinGUp supply-chain incident with NTFS timestamp manipulation, an alternate data stream, and an encrypted DLL configuration.

The five values are concatenated in order without separators, hashed with lowercase SHA-256, and wrapped in the required `flag{...}` format:

```text
flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}
```

The exact 112-byte recipe is:

```text
CVE-2025-155562026-12-16T22:31:47ZS3cr3t_LNK2026-12-16T19:56:03ZMVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====
```

---

## 1. Evidence and approach

The supplied evidence consisted of a Windows disk image and a proxy access log. The investigation used four complementary evidence sources:

1. **Proxy logs** to identify the update request, downloaded installer, and network timeline.
2. **Live NTFS metadata**, especially `$UsnJrnl:$J`, `$MFT`, and `$LogFile`, to establish file creation, execution-related artifacts, and deletion events.
3. **A volume shadow copy (VSS)** to recover the payloads' original creation records after their current timestamps had been manipulated.
4. **Binary and registry analysis** to recover the ADS secret and the DLL's encrypted configuration.

The source VMDK's SHA-256 was:

```text
6a99238532c1bb62f47d3c09ee36d71dc274657570e643ed2f0c1c48b1987ca2
```

The principal extracted binaries had these hashes:

| File | SHA-256 |
|---|---|
| `host.exe` | `0c96ea95f5f2bb1e788f629c08f9a626de5ce1b535c7824d1a65578a5814dc0c` |
| `acme_telemetry.dll` | `ab8bd194262b82fca792aff4657368c1c40cc2b19e53a261ed3fe2ce5c0cfa56` |

The copies extracted from the shadow snapshot had the same hashes as the live copies, allowing the snapshot metadata to be associated confidently with the analyzed binaries.

---

## 2. Reconstructing the incident

### 2.1 The vulnerable update request

The local Notepad++ change log identified version **8.8.7**. The proxy then recorded an update request at `2026-12-16T22:31:39Z`:

```text
GET notepad-plus-plus.org
/update/getDownloadUrl.php?version=8.87&param=x64
```

Three seconds later, at `2026-12-16T22:31:42Z`, the proxy recorded:

```text
GET notepad-plus-plus.org
/repository/npp.8.8.9.Installer.exe
126464 bytes
```

The official CVE record identifies **CVE-2025-15556** as an update-integrity vulnerability in Notepad++ versions before 8.8.9 when using WinGUp. It describes update metadata and installers that are not cryptographically verified, allowing an attacker able to intercept or redirect update traffic to supply an attacker-controlled installer.[1](https://www.cve.org/CVERecord?id=CVE-2025-15556)

That established the first recipe component:

```text
CVE-2025-15556
```

### 2.2 Installer execution and payload staging

The installer prefetch file recorded execution at `2026-12-16T22:31:43.592865Z`. Its referenced files connected the installer to the rest of the chain, including:

- `powershell.exe`
- `sys_update.lnk`
- `sys_update.lnk:secret`
- `task_setup.bat`
- `cmd.exe`

This was important because it distinguished the downloaded installer from the temporary setup script and tied both to the same execution chain.

### 2.3 Scheduled-task persistence

Security event **4698**, record 2712, was generated at `2026-12-16T22:31:45.182762Z`. It contained the new task XML for:

```text
\AcmeCorp_TelemetrySync
```

The task was configured to run:

```text
C:\Users\analyst\AppData\Local\Microsoft\host.exe
```

Relevant task settings included:

- Start boundary: `2026-12-16T23:01:00`
- Principal: `S-1-5-18` (Local System)
- Run level: `HighestAvailable`

This established `host.exe` as the executable used for persistence. Binary analysis subsequently showed the loader relationship between `host.exe` and the secondary payload, `acme_telemetry.dll`.

### 2.4 Cleanup

Two different files were deleted during cleanup, and keeping their events separate was essential:

| Artifact | Exact deletion time (UTC) | USN evidence |
|---|---|---|
| `task_setup.bat` | `2026-12-16T22:31:45.172859600Z` | Live USN line 446632, record `110958-4` |
| `npp.8.8.9.Installer.exe` | `2026-12-16T22:31:47.824141900Z` | Live USN line 446647, record `110667-7` |

The recipe's removal timestamp refers to the **downloaded installer**, not the setup script's earlier self-deletion. The installer's exact USN row was:

```text
110667-7  106125-2  1797460307.824141900  FILE_DELETE CLOSE  npp.8.8.9.Installer.exe
```

Truncating—not rounding—to whole seconds produced:

```text
2026-12-16T22:31:47Z
```

---

## 3. Recovering the short secret from the ADS

The shortcut `sys_update.lnk` contained a named alternate data stream called `secret`. Its ten-byte ciphertext was:

```text
63537d5f7addf1dc41d9
```

The `SOFTWARE` registry hive supplied the machine identifier from:

```text
Microsoft\Cryptography\MachineGuid
```

Value:

```text
984d0b4c-1521-4911-8098-c2519f5b6975
```

Host-loader analysis showed the following construction:

```text
key = SHA256(MachineGuid_ASCII || "sys_update_salt")
plaintext = RC4(key, ciphertext)
```

There was no separator or terminating null byte in the hash input. Decryption produced:

```text
S3cr3t_LNK
```

As an integrity check, encrypting the plaintext again with the same key reproduced the original ciphertext exactly. Thus the third recipe component was:

```text
S3cr3t_LNK
```

---

## 4. Finding the secondary payload's real creation time

### 4.1 Why the live timestamps were insufficient

The current MFT entries contained forged 2025 timestamps. Later USN activity also included `BASIC_INFO_CHANGE` operations and temporary renames involving `temp_move` and `acme.dll`.

The PE header timestamps were not a solution either:

- `host.exe`: `2026-12-16T17:20:03Z`
- `acme_telemetry.dll`: `2026-12-16T17:20:02Z`

Those are linker timestamps, not NTFS file-creation timestamps.

### 4.2 Using the shadow copy

A shadow snapshot was mounted and its NTFS metadata extracted. The store identifier was:

```text
aa4782f6-f9bd-11f1-95ac-0800273cee3a
```

Its creation time was:

```text
2026-12-16T20:31:42.102790000Z
```

The snapshot USN journal preserved the original `FILE_CREATE` records:

| Payload | Snapshot USN evidence | Exact creation time (UTC) |
|---|---|---|
| `acme_telemetry.dll` | Line 285772, record `109085-4` | `2026-12-16T19:56:03.524518600Z` |
| `host.exe` | Line 285777, record `109087-4` | `2026-12-16T19:56:03.540847600Z` |

The DLL row was:

```text
109085-4  106126-2  1797450963.524518600  FILE_CREATE  acme_telemetry.dll
```

Both payloads therefore format to the same required whole-second value:

```text
2026-12-16T19:56:03Z
```

The later `2026-12-16T20:31:27Z` basic-information changes and renames were not creation events and were excluded.

---

## 5. Decrypting the DLL configuration

### 5.1 Locating the encrypted blob

The DLL's `DllMain`, at RVA `0x1741`, ran its configuration routine for `DLL_PROCESS_ATTACH`. It reconstructed a 48-byte ciphertext using six 64-bit `movabs` immediates, called the RC4 routine at RVA `0x1310`, and copied the resulting 48 plaintext bytes into global memory.

The reconstructed ciphertext was:

```text
fcda9fc6fb15f6ec022d331116441da49c4a57be0199121bf46face0c72aff5a5705b9d091d59643b7d683841cec04bc
```

The verification script maps the relevant PE virtual addresses back to file offsets and reads the immediates directly from the DLL rather than relying on a manually copied blob.

### 5.2 Deriving the key and decrypting

The DLL used the same general key construction as the host loader, but with a different salt:

```text
key = SHA256(MachineGuid_ASCII || "c2_config_salt")
plaintext = RC4(key, ciphertext)
```

Decryption produced this 48-character uppercase string:

```text
MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====
```

Two checks confirmed the result:

1. RC4 re-encryption reproduced the original ciphertext.
2. Base32 decoding produced:

   ```text
   edge-sync.cdn-analytics.net
   ```

   Canonical Base32 re-encoding returned the exact 48-character string, including its padding.

A separate `agent_config.ini` value decoded to `https://inventory.acmecorp.local/v1/checkin`, but it belonged to the older `AcmeCorp_AssetScan` PowerShell task. It was not the configuration decrypted by the secondary DLL and was therefore not used.

---

## 6. Building the flag

The verified components, in the required order, were:

| Order | Meaning | Value |
|---:|---|---|
| 1 | CVE | `CVE-2025-15556` |
| 2 | Downloaded installer removal timestamp | `2026-12-16T22:31:47Z` |
| 3 | Short ADS secret | `S3cr3t_LNK` |
| 4 | Secondary payload's real creation timestamp | `2026-12-16T19:56:03Z` |
| 5 | Uppercase encoded DLL configuration | `MVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====` |

Concatenating them without separators gave:

```text
CVE-2025-155562026-12-16T22:31:47ZS3cr3t_LNK2026-12-16T19:56:03ZMVSGOZJNON4W4YZOMNSG4LLBNZQWY6LUNFRXGLTOMV2A====
```

The recipe is exactly **112 ASCII bytes**, with no trailing newline. Its lowercase SHA-256 digest is:

```text
c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e
```

Wrapping that digest in the required flag format gives:

```text
flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}
```

---

## 7. Reproducing the result

The standalone verifier performs the registry lookup, PE immediate reconstruction, RC4 decryption, Base32 validation, exact USN-row lookups, timestamp formatting, and final hashing. It writes the recipe only after all assertions pass.

```bash
cd /home/user/up_to_date
python3 verify_up_to_date.py
sha256sum up_to_date_recipe.bin
wc -c up_to_date_recipe.bin
```

Expected output:

```text
c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e  up_to_date_recipe.bin
112 up_to_date_recipe.bin
```

### Supporting files

| Path | Purpose |
|---|---|
| `proxy-access.log` | Update request and installer-download evidence |
| `usnjls-all.txt` | Live USN creation and deletion records |
| `vss-usnjls-all.txt` | Original payload creation records from the snapshot |
| `extracted/SOFTWARE` | Source of `MachineGuid` |
| `extracted/sys_update.lnk_secret.bin` | Encrypted ADS secret |
| `extracted/host.exe` | Loader binary |
| `extracted/acme_telemetry.dll` | Secondary payload and encrypted configuration |
| `dll-worker.txt` | Focused `DllMain` disassembly |
| `extracted/prefetch-decompressed/NPP.8.8.9.INSTALLER.EXE-91A9B44E.pf` | Installer execution and accessed-file evidence |
| `extracted/Security.evtx` | Scheduled-task creation event |
| `verify_up_to_date.py` | Standalone reproducible verifier |
| `up_to_date_verification.json` | Machine-readable values and evidence |
| `up_to_date_recipe.bin` | Exact bytes used for the final digest |

## Final flag

```text
flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}
```
