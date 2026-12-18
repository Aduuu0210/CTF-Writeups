# The Last Warning

**EyesOpenCTF 2026 | forensics02 | 100 points | F-06**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Forensics (`forensics02`) |
| Points | 100 |
| Challenge ID | F-06 |
| Artifact | `program.py` (1,281 bytes) |
| Technique | SNOW whitespace steganography with compression |
| Recovered flag | `EOCON{0v3er_0bs3rv4t10n_1s_7h3_k3y}` |

**Scope:** Recovery of the accepted flag from the supplied file; no attribution claim is made.

## 1. Inspect the file without executing it

The challenge supplied a Python script rather than a native executable. Its visible code displays an `EOCON` banner and repeatedly prints a status message. More importantly, the file begins with eleven lines containing only spaces and tabs, before the first `import` statement.

These whitespace-only lines are the useful evidence. Their structured mix of tabs and runs of spaces suggests a whitespace-steganography payload. Preserve them exactly: reformatting or trimming the file could destroy the hidden data.

```bash
# Inspect whitespace visibly on Linux
sed -n '1,14l' program.py
```

## 2. Extract the hidden compressed message

Use `stegsnow`, an implementation of SNOW whitespace steganography. The `-C` option enables decompression during extraction:

```bash
sudo apt-get install stegsnow
stegsnow -C program.py
```

Extraction produced the following standard output:

```text
EOCON{0v3er_0bs3rv4t10n_1s_7h3_k3y}nu
```

The tool also reported a residual-bit warning. The flag is the complete brace-delimited `EOCON{...}` value; the trailing `nu` is outside that value and is not submitted.

## 3. Submit the recovered flag

```text
EOCON{0v3er_0bs3rv4t10n_1s_7h3_k3y}
```

Preserve the exact spelling, including `0v3er`, and the `EOCON` prefix. The competitor submitted this value and confirmed that the challenge accepted it.
