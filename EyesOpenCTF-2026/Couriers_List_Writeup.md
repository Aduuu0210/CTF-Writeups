# The Courier’s List

**EyesOpenCTF 2026 write-up**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Network analysis / forensics |
| Points | 200 |
| Location | Douala |
| Artifact | `douala_inventory_index.pcap` |
| Recovered flag | `EOC{echo_lumen_5y5shgub}` |

## Summary

The workbench PCAP is not ordinary Ethernet traffic. Its link type is Linux USB monitor, and the capture consists of USB interrupt-IN transfers from a keyboard-like HID device. Each useful transfer carries an eight-byte boot-keyboard report. Reading the key-down reports in timestamp order and skipping the all-zero key-release reports reveals the courier’s text.

The raw key sequence contains two damaged/ambiguous characters: HID usage `0x02` is not printable, and the last report contains `]` rather than a shifted `}`. The EyesOpen flag prefix and the capture’s partial/corrupted context resolve these as `O` and `}`. The 19-character flag body also matches the Directorate’s catalog-count clue.

## Workbench artifact

The private workbench identifies the mounted capture as:

```text
douala_inventory_index.pcap
```

Its built-in tools include `capinfos`, `tshark`, a PCAP viewer, and a terminal. The artifact is only a few kilobytes, so the useful task is protocol identification and ordered payload interpretation rather than reconstructing a large file transfer.

## 1. Identify the capture

Inspect the capture metadata and packet list:

```bash
capinfos "$PCAP_FILE"
tshark -r "$PCAP_FILE" -T fields \
   -e frame.number -e frame.time_relative -e _ws.col.Protocol -e _ws.col.Info
```

The link type identifies Linux USB monitor records. The useful transfers are interrupt IN reports from endpoint `0x81`; each carries eight bytes of HID keyboard state. In a boot-keyboard report:

| Byte(s) | Meaning |
|---|---|
| Byte 0 | Modifier bitfield (`0x02` = left Shift) |
| Byte 1 | Reserved |
| Bytes 2–7 | Up to six pressed-key HID usages |

A report containing six zero key slots is a release event, not another character. Preserve packet timestamp order and read only the key-down report for each press.

To list the captured USB payload bytes (the exact field name can vary slightly with Wireshark/`tshark` builds):

```bash
tshark -r "$PCAP_FILE" -Y 'usb.capdata' \
   -T fields -e frame.number -e usb.endpoint_address -e usb.capdata
```

## 2. Decode the HID reports

For the standard HID keyboard usage table, `0x04`–`0x1d` map to `a`–`z`; `0x1e`–`0x27` map to `1`–`0`. Modifier bit `0x02` applies Shift. The capture’s pressed-key reports, in sender order, decode to:

```text
E ? C { e c h o _ l u m e n _ 5 y 5 s h g u b ]
```

Combined, the uncorrected text is:

```text
E?C{echo_lumen_5y5shgub]
```

The first four characters identify the intended prefix as `EOC{`. The second report contains usage `0x02` (`POSTFail` in the HID keyboard usage table), which is not a printable key; reconstruct it as `O` from that prefix. The final usage is `0x30`, which is `]` without Shift. Given the incomplete/corrupted capture and the flag delimiters, restore the closing brace.

The reconstructed string is:

```text
EOC{echo_lumen_5y5shgub}
```

The body `echo_lumen_5y5shgub` has 19 characters, matching the Directorate’s catalog-count clue.

## 3. Optional decoder for `tshark` payload output

This small helper maps eight-byte keyboard reports to text while keeping invalid HID usages visible for manual recovery:

```python
import os
import subprocess

pcap = os.environ["PCAP_FILE"]
raw = subprocess.check_output([
    "tshark", "-r", pcap, "-Y", "usb.capdata",
    "-T", "fields", "-e", "usb.capdata",
], text=True)

base = {i + 4: chr(ord("a") + i) for i in range(26)}
base.update({0x1E + i: str((i + 1) % 10) for i in range(10)})
base.update({
    0x28: chr(10), 0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[",
    0x30: "]", 0x31: chr(92), 0x33: ";", 0x34: chr(39), 0x35: chr(96),
    0x36: ",", 0x37: ".", 0x38: "/",
})
shifted = {
    "1": "!", "2": "@", "3": "#", "4": "$", "5": "%",
    "6": "^", "7": "&", "8": "*", "9": "(", "0": ")",
    "-": "_", "=": "+", "[": "{", "]": "}", chr(92): "|",
    ";": ":", chr(39): chr(34), chr(96): chr(126),
    ",": "<", ".": ">", "/": "?",
}

out = []
for line in raw.splitlines():
    h = line.strip().replace(":", "")
    if not h:
        continue
    report = bytes.fromhex(h)
    if len(report) < 8:
        continue
    modifiers = report[0]
    for usage in report[2:8]:
        if usage == 0:  # key-release / empty slot
            continue
        char = base.get(usage)
        if char is None:
            out.append("?")  # preserve damaged/unknown report for review
        elif modifiers & 0x22:  # left or right Shift
            out.append(shifted.get(char, char.upper()))
        else:
            out.append(char)

print("".join(out))
```

## Result

The reconstructed EyesOpen Codex fragment was accepted as:

```text
EOC{echo_lumen_5y5shgub}
```

## Takeaways

- A `.pcap` file is not necessarily Ethernet/IP traffic; inspect the link type first.
- USB boot-keyboard reports contain modifier state and key usages, not ASCII characters.
- Key-down and key-release reports must be distinguished, and packet order must be preserved.
- Invalid HID usages and a missing final modifier are clues to reconstruct with the challenge’s flag syntax and the stated artifact count.
