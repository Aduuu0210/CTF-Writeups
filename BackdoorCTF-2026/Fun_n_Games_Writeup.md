# fun-n-games — Reverse Engineering Writeup

**BackdoorCTF 2026 write-up** — played with team [3p1t0m3](https://ctftime.org/team/426943)

**Challenge:** fun-n-games  
**Category:** Reverse Engineering  
**Points:** 486  
**Solves:** 86  
**Author:** Pr15h  
**Prompt:** “Don’t Give Up!”  
**Flag:** `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}`

## TL;DR

The challenge has two cooperating ARM64 components: an outer tracer and a captured inner ELF. The outer component traces the inner program, services its trap/callback events, maintains the domino and cryptographic state, and performs the final exchange.

The first stage is a four-digit guessing game. The recovered secret is `5245`; it produces `exact 4 partial 0`, `solved in 1`, and the table value `0d309bfaca3562de67440a8409425136`.

The second stage consists of three rounds of six face-down domino tiles. A winning run must play all 18 tiles legally and satisfy the final exchange and flag check. Each move supplies an end (`l` or `r`), two digits, and a call from 0 to 99. The inner tile programs are substitution-mapped bytecode, while their operands remain raw bytes.

The useful search constraint is the bonus rule: after a legal placement, a bonus is awarded when the new score is a positive multiple of five and the call equals `score / 5`. Each fixed round hand has exactly one six-tile trail with three bonus opportunities. Taking all three opportunities in every round gives nine bonuses and cumulative bonus score 29. All non-bonus calls in the accepted run are zero.

The final inner path derives a 50-byte candidate with HKDF-SHA256 and ChaCha20, XORs it with the embedded ciphertext, hashes the result, and prints it only when the status byte is zero and the digest matches. A clean run of the unmodified binaries printed `checksum ok`, the flag, and `CHALLENGE EXIT 0`.

## 1. Components and dynamic-analysis setup

The analyzed components have these SHA-256 hashes:

| Component | SHA-256 |
|---|---|
| Outer tracer | `5c1a96e2b78a671252ab4b9cf1a9ac2333955f2a6bb20e84783dfcda3767e0b0` |
| Captured inner ELF | `c6ef5016c2f40f291586a383d311cfd98128ea6865ab2f5cb5e3340f1b9086a3` |

Plain `qemu-user` was not sufficient for the genuine outer tracer: its child `ptrace` path returned `ENOSYS`, and the process exited with status 126. I therefore used full-system ARM64 QEMU with the supplied kernel/initramfs setup and a GDB stub on TCP port 12345.

The captured inner ELF is `fun_n_games/payload.bin`; `payload` is an executable copy. `payload_gate` is an analysis-only patched copy. It was **not** used for genuine solving or final verification.

Guarded breakpoints were placed at the outer dispatch entry/resume sites (`0x402cc8` and `0x402d34`), the inner move entry/return sites (`0x403d40` and `0x4054fc`), and the finalization/KDF path (`0x405ea0`, `0x4066f0`, and `0x406034`). This avoided the stale-register and shared-context problems of earlier broad traces.

## 2. First stage and game interface

The recovered first-stage input is:

```text
5245
```

The original program responds:

```text
exact 4  partial 0
solved in 1
table 0d309bfaca3562de67440a8409425136
```

Each subsequent move uses three input lines:

```text
l-or-r
two-digits
call
```

For example, `r`, `03`, `2` means play digits 0 and 3 at the right end with call 2. The inner eight-byte move ABI is:

```text
byte 0:      global tile number, 1..18
bytes 1..3:  zero
byte 4:      end, 0 for left and 1 for right
byte 5:      first digit
byte 6:      second digit
byte 7:      call
```

## 3. Recovered round state

The three live hands matched the recovered deterministic shuffle byte-for-byte:

| Round | Initial endpoints `(left, right)` | Six available pairs | Starting score |
|---:|:---:|---|---:|
| 1 | `(5, 1)` | `(0,2), (0,5), (0,3), (6,6), (2,6), (0,1)` | 6 |
| 2 | `(2, 1)` | `(1,3), (2,4), (1,5), (0,0), (0,4), (3,5)` | 3 |
| 3 | `(3, 0)` | `(0,2), (3,6), (1,6), (1,2), (1,4), (1,1)` | 3 |

In the initial outer state, the available domino indices are `1, 2, 3, 5, 20, 48`, and index 12, corresponding to `(1,5)`, is already marked used. The domino index used by callback 28 is:

```text
index(a, b) = min(a, b) * 7 + max(a, b)
```

Callback 28 returns 0 for an accepted placement, 2 for an already-used domino, and 3 for an unavailable or invalid domino. Acceptance adds `a + b` to the outer score, marks the domino used, and increments the played count.

The initial round endpoints are stored at inner offsets `0x1b8/0x1b9`. At tiles 1, 7, and 13, they initialize the persistent VM endpoint/score registers. During a round, the current endpoints and score are in those VM registers; the initial-endpoint bytes and the outer hand-endpoint bytes are not the current-endpoint storage. At a round boundary, the type-2 exchange replaces the initial-endpoint bytes for the next hand.

## 4. Inner bytecode and move semantics

Only opcode bytes are substitution-mapped. Register numbers, immediates, and branch operands are raw little-endian values. The map derivation uses a validated 255-swap shuffle and matched all 256 captured map bytes.

All 18 decoded tile programs have the same logical structure. In pseudocode, with `A` and `B` as the two supplied digits:

```text
selected_endpoint = end ? current_right : current_left
if A != selected_endpoint:
    fail

status = callback28(A, B)
if status != 0:
    fail

current_score += A + B
if end == left:
    current_left = B
else:
    current_right = B

callback_result = callback29(call)
transcript = (failure_register,
              current_left, current_right,
              current_score, callback_result)
require failure_register == 0
```

The first tile of each round also performs a transcript-key HMAC using the round number and initial endpoints before running the tile program.

Callback 29 implements the bonus predicate. For the small nonnegative scores in this game, the assembly’s low-16-bit product test is equivalent to:

```text
bonus = (score > 4 and score % 5 == 0 and call == score // 5)
```

On a bonus, `q = score // 5` is added to the cumulative bonus score and the bonus count increases by one. Callback 29 also returns a 16-bit HMAC-derived value used in the inner transcript.

## 5. Per-move cryptographic transition

After a successful inner VM run, the outer type-3 path computes a new 32-byte rolling key. The inner object then derives 44 bytes with HKDF-SHA256:

```text
OKM = HKDF-SHA256(
    salt = H1,
    IKM  = old_inner[0x1fa : 0x21a],
    info = 21 00 || global_tile || new_parent_key,
    L    = 44
)
```

The first 32 bytes become the new inner move key. The remaining 12 bytes are the ChaCha20 nonce. The 48-byte value stored at inner `0x21a..0x249` is the ChaCha20 keystream obtained with key `OKM[:32]`, nonce `OKM[32:44]`, and block counter equal to the global tile number.

The precise message layouts and state offsets are implemented in `fun_n_games/solver_model.py` and `fun_n_games/offline_vm.py`. Most importantly, the model was checked against the complete live run rather than only the first move:

- All 18 moves matched all **768 inner-object bytes** after the transition.
- All 18 moves matched all **312 outer-state bytes** after the type-3 transition.
- Every per-move `inner_diff` and `outer_diff` value in `fun_n_games/vm_full_model_check.txt` is zero. The only entry/return differences in that report are the expected initial-endpoint updates at the two round boundaries.

This makes the model a validated transition model for the accepted path, not merely a source of offline candidates.

## 6. Constraining the 18-move search

I enumerated the legal ordered placement trails for each fixed six-tile hand, tracking the current endpoints, score, used dominoes, and bonus opportunities.

| Round | Legal trails enumerated | Maximum bonus opportunities | Trails attaining the maximum | Final round score |
|---:|---:|---:|---:|---:|
| 1 | 30 | 3 | 1 | 37 |
| 2 | 40 | 3 | 1 | 31 |
| 3 | 70 | 3 | 1 | 31 |

The search therefore selects the unique three-opportunity trail in each round. At each opportunity, the call is `score / 5`; at every other move, the accepted solution uses call zero.

This gives:

- 18 successful placements out of 18;
- 9 bonuses in total;
- cumulative bonus score `2+3+5+3+5+5+1+2+3 = 29`;
- final outer mode 3 after the successful type-5 exchange.

The outer type-5 success path requires mode 2, no failure, and played count 18 before the exchange. Its response has the 10-byte form when the bonus count is 9; the verified run satisfies that condition.

## 7. Final exchange and flag derivation

At inner `0x405ea0`, the successful finalization path requires the inner success count at `+0x2ec` to equal 18. The outer type-5 event immediately before the accepted exchange had:

```text
played       = 18
failure      = 0
mode         = 2
bonus score  = 29
bonus count  = 9
```

After the exchange, the outer mode was 3.

The final KDF call consumes the current 32-byte move key, the 32-byte transcript key, and the captured 32-byte response buffer. Its exact construction is:

```text
info = 34 00 || response_buffer[32]
OKM  = HKDF-SHA256(
           salt = transcript_key,
           IKM  = current_move_key,
           info = info,
           L    = 44
       )
stream = ChaCha20(
             key     = OKM[0:32],
             nonce   = OKM[32:44],
             counter = 0,
             length  = 50
         )
candidate = stream XOR embedded_ciphertext[50]
```

The embedded ciphertext begins at inner virtual address `0x698318`. The live final values used in the successful run were:

```text
current_move_key:
1694a7547c8a48699dc0d176cc3c2488698bba56bd4ce44195f583abd51b26bf

transcript_key:
d1db1b136140780ce945dc1f01710331412c87dbbf5157d8ca42819aa1ba56600

response_buffer:
b719bf93b4ea1caab773f099093505c1bee46b4386b5e6ede6a24e1efbefa052
```

Reproducing the formula offline with those captured values gives:

```text
flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
```

The candidate is exactly 50 bytes. Its full SHA-256 is:

```text
0e2209cebc11b8576641c6a881f8dc646edb9175074016542ca9c50b0d755734
```

The program compares the first eight digest bytes with the embedded target `0e2209cebc11b857`. Printing also requires inner status byte `+0x2f0` to be zero; it was zero in the live run.

## 8. Accepted 18-move solution

`L` and `R` below are notation only; the exact input file uses lowercase `l` and `r`.

| Global tile | Round tile | End | Digits | Call | Score after | Bonus |
|---:|:---:|:---:|:---:|---:|---:|:---:|
| 1 | 1/1 | R | 10 | 0 | 7 | — |
| 2 | 1/2 | R | 03 | 2 | 10 | +2 |
| 3 | 1/3 | L | 50 | 3 | 15 | +3 |
| 4 | 1/4 | L | 02 | 0 | 17 | — |
| 5 | 1/5 | L | 26 | 5 | 25 | +5 |
| 6 | 1/6 | L | 66 | 0 | 37 | — |
| 7 | 2/1 | R | 13 | 0 | 7 | — |
| 8 | 2/2 | R | 35 | 3 | 15 | +3 |
| 9 | 2/3 | L | 24 | 0 | 21 | — |
| 10 | 2/4 | L | 40 | 5 | 25 | +5 |
| 11 | 2/5 | L | 00 | 5 | 25 | +5 |
| 12 | 2/6 | R | 51 | 0 | 31 | — |
| 13 | 3/1 | R | 02 | 1 | 5 | +1 |
| 14 | 3/2 | R | 21 | 0 | 8 | — |
| 15 | 3/3 | R | 11 | 2 | 10 | +2 |
| 16 | 3/4 | R | 14 | 3 | 15 | +3 |
| 17 | 3/5 | L | 36 | 0 | 24 | — |
| 18 | 3/6 | L | 61 | 0 | 31 | — |

The exact contents of [`fun_n_games/solution.input`](fun_n_games/solution.input) are:

```text
5245
r
10
0
r
03
2
l
50
3
l
02
0
l
26
5
l
66
0
r
13
0
r
35
3
l
24
0
l
40
5
l
00
5
r
51
0
r
02
1
r
21
0
r
11
2
r
14
3
l
36
0
l
61
0
```

The file has 55 lines: one first-stage line followed by three lines for each of 18 moves. Its SHA-256 is:

```text
f195d84a10645ddd6275f3f6b0991c0bd32af5c174108c11f277ae725a02f1a1
```

## 9. Clean original-binary verification

The bootable replay image is [`fun_n_games/vm/initramfs_full.cpio.gz`](fun_n_games/vm/initramfs_full.cpio.gz). A clean full-system run without GDB used the unmodified outer tracer and captured inner ELF. The end of [`fun_n_games/vm_full_qemu.out`](fun_n_games/vm_full_qemu.out) is:

```text
checksum ok
flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
=== CHALLENGE EXIT 0 ===
```

The guarded capture in [`fun_n_games/vm_full.out`](fun_n_games/vm_full.out) independently contains all 18 inner entries/returns, both round exchanges, the final type-5 exchange, the final KDF inputs, the 50-byte candidate, and its digest.

## 10. Useful fun-n-games artifacts

| File | Purpose |
|---|---|
| [`solution.input`](fun_n_games/solution.input) | Exact accepted 55-line input |
| [`solution.md`](fun_n_games/solution.md) | Short standalone solution summary |
| [`vm_full_qemu.out`](fun_n_games/vm_full_qemu.out) | Clean original-binary verification log |
| [`vm_full.out`](fun_n_games/vm_full.out) | Guarded live outer/inner/final-KDF capture |
| [`vm_full_model_check.txt`](fun_n_games/vm_full_model_check.txt) | Per-move zero-diff checks and round-boundary comparisons |
| [`vm/initramfs_full.cpio.gz`](fun_n_games/vm/initramfs_full.cpio.gz) | Bootable replay initramfs |
| [`solver_model.py`](fun_n_games/solver_model.py) | Live-validated outer/inner transition model |
| [`offline_vm.py`](fun_n_games/offline_vm.py) | Map derivation and inner bytecode interpreter |
| [`enumerate_trails.py`](fun_n_games/enumerate_trails.py) | Round-trail and bonus-opportunity enumerator |
| [`trails.txt`](fun_n_games/trails.txt) | Enumerated trail results |
| [`disasm_tiles.py`](fun_n_games/disasm_tiles.py), [`tiles_disasm.txt`](fun_n_games/tiles_disasm.txt) | Decode of all 18 mapped tile programs |

## 11. Main lessons

1. **Use the right execution environment.** The genuine outer tracer needs full-system ARM64 emulation because its child tracing path is unavailable under plain `qemu-user`.
2. **Keep analysis patches separate from evidence.** `payload_gate` was useful only for analysis; the accepted result comes from the original outer and inner binaries.
3. **Validate models byte-for-byte.** A plausible offline transition is not enough. Here, every accepted move was checked against all 768 inner bytes and all 312 outer bytes.
4. **Use final gates to constrain the search.** The bonus rule and nine-bonus final path reduce the domino search to one maximum-bonus trail per round.
5. **Finish with a clean target-binary run.** The flag is accepted because the unmodified program printed `checksum ok` and exited 0, not because an offline decrypt merely looked plausible.
