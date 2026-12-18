# The Office of Silence

**EyesOpenCTF · 400 points · Douala**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF |
| Year | 2026, inferred from the other write-ups in this collection; the source PDF does not print the year |
| Category | Forensics |
| Points | 400 |
| Location | Douala |
| Artifact | `continuity_report.docm` (macro-enabled Word document) |
| Recovered flag | `EOC{blade_crane_bd4g2qrk29}` |

## Summary

The relevant mailbox item was an email from **Directorate Administrative Office** (`admin-office@directorate-admin.net`) with the subject “Internal continuity report - please review before Tuesday.” The message said the attached document was protected and urged the recipient to enable editing and content.

The attachment’s extracted VBA source contains an `AutoOpen` entry point. That procedure calls `RevealFlag`, which passes a Base64-looking string to a function named `DecodeBase64`. The function body is a pass-through (`DecodeBase64 = s`), not a decoder. Decoding the string statically yields the challenge value:

```text
EOC{blade_crane_bd4g2qrk29}
```

The analysis was static; the document and its macros were not opened or executed.

## Evidence and method

### 1. Identify the relevant email

The inbox listing showed four messages. The one matching the challenge narrative was:

- **From:** Directorate Administrative Office (`admin-office@directorate-admin.net`)
- **Subject:** Internal continuity report - please review before Tuesday
- **Attachment:** `continuity_report.docm`
- **Instruction in the message:** Enable editing and content to see the full report.

The request to enable content is a warning sign for a macro-enabled Office document. Keep macros disabled and inspect the file statically.

### 2. Extract the VBA without running it

In WSL, `olevba` was installed in an isolated Python virtual environment to avoid modifying the system Python installation:

```bash
sudo apt update
sudo apt install -y python3-venv
python3 -m venv ~/.venvs/oletools
source ~/.venvs/oletools/bin/activate
python -m pip install oletools
```

From the directory containing the attachment, extract and decode any obfuscated VBA text:

```bash
olevba --code --decode continuity_report.docm
```

The relevant source reported by `olevba` was:

```vb
Sub AutoOpen()
    RevealFlag
End Sub

Sub RevealFlag()
    Dim flag As String
    flag = DecodeBase64("RU9De2JsYWRlX2NyYW5lX2JkNGcycXJrMjl9")
    MsgBox flag
End Sub

Function DecodeBase64(ByVal s As String) As String
    ' Base64-decoded at runtime; analysts recover it statically.
    DecodeBase64 = s
End Function
```

### 3. Follow the execution path

`AutoOpen` is the document-open macro entry point. It calls `RevealFlag`, which assigns the string to `flag` and displays it with `MsgBox`.

Despite its name and comment, `DecodeBase64` does not perform Base64 decoding: it returns its input unchanged. Therefore, decode the literal independently rather than trusting the function name. For example:

```bash
python3 - <<'PY'
import base64
encoded = "RU9De2JsYWRlX2NyYW5lX2JkNGcycXJrMjl9"
print(base64.b64decode(encoded).decode())
PY
```

Output:

```text
EOC{blade_crane_bd4g2qrk29}
```

## Conclusion

The evidence points to the mailbox attachment as the document’s point of entry: opening it would invoke `AutoOpen`, which reaches the flag-revealing routine. The recovered value is:

```text
EOC{blade_crane_bd4g2qrk29}
```

No network destination or later propagation mechanism appears in the VBA source provided for this analysis. The conclusion is limited to the email and macro output examined; challenge acceptance was not independently recorded in this write-up.

## Safety note

Do not enable editing/content or execute macros in the original document. Static extraction with `olevba` is sufficient for the analysis above.
