# Seven Missing Minutes

**EyesOpenCTF 2026 | Forensics | 400 points**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Forensics |
| Points | 400 |
| Intermediate log flag | `EOC{comet_forge_y24stehpp9}` |
| Final flag | `EOC{flint_maple_jcycpmjfx}` |

**Scope:** This write-up covers the flag-recovery path and the investigation answers required to unlock the final flag. It does not claim a complete reconstruction of the seven-minute gap or a verified count of realities.

## 1. Locate the encoded log value

In the Port Aurora SIEM, searching for `watcher.nora7` revealed six Windows Security Event ID 4769 service-ticket requests between 09:38:11 and 09:47:15 on November 18, 2026. They used RC4-HMAC (ticket encryption type `0x17`) and client address `::ffff:10.40.12.77`. The earliest request contained an unusual Base64 value in **Service Name**:

```text
Time:    2026-11-18T09:38:11Z
Host:    dc01
EventID: 4769
Account: watcher.nora7@EYESOPEN.EXAMPLE
Client:  ::ffff:10.40.12.77
Etype:   0x17

YwBvAG0AZQB0AF8AZgBvAHIAZwBlAF8AeQAyADQAcwB0AGUAaABwAHAAOQA=
```

## 2. Decode Base64 as UTF-16LE

Decode the **Service Name** from Base64, then interpret the resulting bytes as UTF-16LE:

```python
import base64

encoded = (
    'YwBvAG0AZQB0AF8AZgBvAHIAZwBlAF8A'
    'eQAyADQAcwB0AGUAaABwAHAAOQA='
)
print(base64.b64decode(encoded).decode('utf-16le'))
```

Decoded value:

```text
comet_forge_y24stehpp9
```

The accepted log flag used the `EOC` wrapper:

```text
EOC{comet_forge_y24stehpp9}
```

## 3. Answer the SIEM investigation questions

The **Submit findings** page required three answers in addition to the log flag. All three were confirmed correct by the challenge checker:

1. **Discovery:** `T1087.002` (Domain Account Discovery). LDAP queries enumerated domain users, including the filter below:

   ```text
   &(objectClass=user)(sAMAccountName=*)
   ```

2. **Credential Access:** `T1558.003` (Kerberoasting). The suspicious service-ticket requests used RC4-HMAC, encryption type `0x17`.

3. **Primary attacker source IP:** `203.0.113.77`. The campaign timeline grouped 44 external SSH password-failure alerts, two additional brute-force alerts, and three suspicious outbound/C2-port alerts under this IP. The checker confirmed it as the required answer. The later RC4-ticket client, `10.40.12.77`, was not the accepted primary-attacker answer.

## 4. Reveal and submit the final flag

On the SIEM **Submit findings** page:

1. Validate the three investigation answers.
2. Enter `EOC{comet_forge_y24stehpp9}` in **LOG FLAG**.
3. Select **Validate & Reveal Flag**.

The competitor reported that the SIEM revealed:

```text
EOC{flint_maple_jcycpmjfx}
```

Submit this final flag to the **Seven Missing Minutes** challenge in CTFd. The log flag is an intermediate input to the SIEM, not the final CTFd answer.
