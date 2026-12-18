# The Observer Test

**EyesOpenCTF 2026 | REV | MEDIUM | 200 points**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Reverse engineering (REV) |
| Difficulty | MEDIUM |
| Points | 200 |
| Artifact | `challenge` (64-bit x86 ELF PIE), unpacked from `quiet_relay.zip` |
| Method | Static reverse engineering; no debugger required |
| Recovered token / flag | `EOC{maple_onyx_jvv8uz3hr}` |

**Objective:** Recover the Directorate seal token without being stopped by the anti-analysis gate.

## 1. Inspect before running

The ZIP contains `README.md` and a stripped 64-bit ELF executable named `challenge`. The README warns that the binary implements anti-debugging checks. Static inspection with `objdump` and `readelf` avoids disturbing those checks entirely.

```bash
file unpacked/challenge
readelf -S unpacked/challenge
objdump -d -M intel unpacked/challenge > disasm.txt
```

## 2. Recover the validation routine

The executable prompts for a **Token** and compares it against encrypted bytes stored in `.rodata`. The validation function rejects inputs longer than `0x3f` bytes. For each accepted input byte it performs a repeating four-byte XOR against the key at virtual address `0x2020`. The key is:

```text
c7 4a 9e 31
```

The encrypted target begins at virtual address `0x2040`:

```text
82 05 dd 4a aa 2b ee 5d a2 15 f1 5f be 32 c1 5b
b1 3c a6 44 bd 79 f6 43 ba
```

## 3. Reverse the repeating-key XOR

Because the comparison is `input XOR key = encrypted byte`, the original byte is `encrypted byte XOR key byte` at the same position modulo four. The following Python reverses it:

```python
key = bytes([0xc7, 0x4a, 0x9e, 0x31])
target = bytes([
    0x82, 0x05, 0xdd, 0x4a, 0xaa, 0x2b, 0xee, 0x5d,
    0xa2, 0x15, 0xf1, 0x5f, 0xbe, 0x32, 0xc1, 0x5b,
    0xb1, 0x3c, 0xa6, 0x44, 0xbd, 0x79, 0xf6, 0x43,
    0xba
])
print(bytes(b ^ key[i % 4] for i, b in enumerate(target)).decode())
```

Output:

```text
EOC{maple_onyx_jvv8uz3hr}
```

## 4. Understand the anti-analysis path

The anti-debug helper calls `ptrace` and treats a negative result as evidence that a tracer is attached. A second helper uses `rdtsc` before and after a fixed computational loop; if the measured delta is greater than `0x7a120` cycles, the timing check fails. The main routine calls those gates before opening the prompt and prints `Integrity check failed` when either gate reports interference.

These checks are relevant to running under a debugger, but they do not encrypt the target. Static recovery avoids needing to patch, use `LD_PRELOAD`, or otherwise bypass the routine.

## 5. Verify the token

Running the executable directly and entering the recovered token prints the expected validation message:

```text
Token: Valid.
```

The challenge output reports this token as valid. Submit the complete brace-delimited value exactly as shown:

```text
EOC{maple_onyx_jvv8uz3hr}
```

**Note:** Preserve the `EOC` prefix. It does not use the `EOCON` prefix.
