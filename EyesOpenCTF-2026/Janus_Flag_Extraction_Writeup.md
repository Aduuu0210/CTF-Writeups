# Memory of Janus

**Flag extraction write-up | EyesOpenCTF 2026**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Not stated in the source PDF |
| Points | Not stated in the source PDF |
| Artifact | `midnight_orchard.bin` (131,072 bytes) |
| Technique | ASCII string extraction followed by ROT13 |
| Recovered flag | `EOC{pine_comet_ufvujyx2fz}` |

## 1. Extract readable strings

Search the binary for printable ASCII strings and display their hexadecimal offsets:

```bash
strings -a -t x -n 9 midnight_orchard.bin
```

The output contains a flag-shaped string at hexadecimal offset `0xCCCC`:

```text
cccc RBP{cvar_pbzrg_hsihwlk2sm}
```

## 2. Decode with ROT13

Applying ROT13 to the string converts the prefix `RBP` into `EOC` and reveals the flag. ROT13 rotates letters by 13 positions; digits and punctuation remain unchanged.

```python
import codecs

encoded = 'RBP{cvar_pbzrg_hsihwlk2sm}'
print(codecs.decode(encoded, 'rot_13'))
```

## 3. Recovered flag

```text
EOC{pine_comet_ufvujyx2fz}
```

**Result:** Submitted successfully; acceptance confirmed by the competitor.
