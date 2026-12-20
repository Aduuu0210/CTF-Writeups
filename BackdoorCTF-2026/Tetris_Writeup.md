# Tetris — Reverse Engineering Writeup

**BackdoorCTF 2026 write-up** — played with team [3p1t0m3](https://ctftime.org/team/426943)

**Challenge:** Tetris  
**Category:** Reverse Engineering  
**Points:** 500  
**Author:** sh4rk  
**Flag:** `flag{vmception!}`

## TL;DR

The challenge accepts a file containing exactly 30 hard-drop actions. Although the public objective mentions an 850-point run, scoring 850 is not enough: the program also checks three checkpoint boards and native checkpoint state before it will decrypt and print the flag.

The main game logic is implemented by a custom virtual machine. I recovered the fixed piece sequence and rotation masks, built a small board simulator, recovered the VM's scoring rules, and used the checkpoint score/line/combo deltas to constrain a meet-in-the-middle search. The search was split into three 10-action segments.

An important subtlety was that two different action histories can produce the same visible board. The native checkpoint path distinguishes some of those histories, so deduplicating only by board can discard the required solution. Preserving multiple paths and testing the resulting candidates with the unmodified binary produced the accepted replay.

The final replay is in [`solution.replay`](solution.replay), and the writeup's verification output is in [`verified_solution.out`](verified_solution.out).

---

## 1. Challenge interface

Running the binary with `--help` gives the following contract:

```text
usage: ./challenge [--replay FILE] [--gui]
  --replay FILE     execute a 30-placement replay headlessly
  --gui             open the SDL2 window (default when no replay is given)

Replay format (exactly 30 actions, one per line):
  piece_index rotation x
  piece_index: 0..29, the position in the fixed piece sequence
               (not the piece type id); must be sequential
  rotation:    0..3, orientation of the piece
  x:           0..9, board column of the piece mask's origin
               (its leftmost/topmost trimmed-mask column)
Blank lines and lines starting with # are ignored; CRLF and tabs
are accepted. The piece is hard-dropped from the top.

Objective: reconstruct one designated 850-point run. A different
sequence scoring 850 points is not sufficient.
```

Thus, the input does not contain a flag or a key. It contains only placements, and the program must reach its final accepted state before printing the flag.

The analyzed binary was a stripped x86-64 PIE with SHA-256:

```text
cafadaf2e55e242905259e48dec1e66f7e0e8ca54260cd9509cd6c5651a90969
```

A dummy replay was rejected, which provided a useful baseline for dynamic tracing.

---

## 2. Finding the real game logic

Initial static analysis showed a large C++ binary with SDL and threading support, but the obvious game-looking functions did not contain a straightforward straight-line implementation of the replay rules. Dynamic tracing gave a more useful entry point:

- The action service at PIE-relative `0xb5d0` validates and marshals an action.
- It reenters the VM through `0x14d51`, with the action entry PC at `0x10000`.
- A breakpoint at the call site around `0xb861` allowed the complete 128 KiB VM image to be dumped as `vm_full.bin`.
- VM callbacks cross back into native code. In particular, callback opcode 19 reaches the native callback dispatcher through the thunk at `0xa710` and the dispatcher at `0x14e41`.

For this binary, the PIE base could be recovered during startup with:

```gdb
break __libc_start_main
continue
set $base = $rdi - 0x3d00
```

This made it possible to set breakpoints on the PIE-relative addresses above.

The VM image contains four code banks at `0x10000`, `0x14000`, `0x18000`, and `0x1c000`. Shared data lives below `0x10000`. Instructions are 12-byte records:

```c
struct vm_insn {
    uint8_t opcode;
    uint8_t padding[3];
    int64_t immediate;
}; // 12 bytes
```

The recovered opcode map was:

| Opcode | Operation |
|---:|---|
| 1 | Push immediate |
| 2 | Direct 64-bit load |
| 3 | Pop/discard |
| 4 | Duplicate top of stack |
| 5 | Swap top two stack values |
| 6 | Indirect 64-bit load |
| 7 | Indirect 64-bit store |
| 8 | Add |
| 9 | Subtract (`second - top`) |
| 10 | XOR |
| 11 | AND |
| 12 | Multiply |
| 13 | Rotate left |
| 14 | Unconditional relative jump |
| 15 | Pop and jump if zero |
| 16 | Relative call |
| 17 | Return |
| 18 | Halt |
| 19 | Native callback; low byte of immediate selects the callback |
| 20 | Rotate right |
| 21 | Shift right |

Relative branches and calls use `next_pc + immediate` as their target. Direct VM loads and stores are restricted to the shared-data region.

I wrote a disassembler and a provisional interpreter (`vm_dis.py` and `vm_emulate.py`). The interpreter was useful for recovering board and scoring semantics, but it initially stopped at native callback 3. It was not treated as a complete replacement for the binary. Native execution remained the authority for callback, checkpoint, and finalization behavior.

---

## 3. Recovering the fixed Tetris data

The decoded initialization data contains all 30 piece types and all rotation masks. The fixed sequence, indexed by replay action number, is:

```text
0 1 5 3 4 6 2 3 0 6 2 5 4 1 6 2 5 4 0 3 1 5 2 4 3 1 6 0 3 0
```

The data was recovered from `post_init.bin`:

- Rotation masks: offset `0x300`, 28 entries, each containing four little-endian 16-bit rows.
- Piece sequence: offset `0xab0`, 30 bytes.

The board is represented as 20 rows. Each row uses the low ten bits as columns, so a full row is `0x3ff`. A hard drop finds the lowest non-colliding position for the shifted mask, ORs the piece into the board, and compacts the board after removing full rows:

```python
FULL = 0x3ff
cleared = [row for row in board if row == FULL]
if cleared:
    board[:] = [0] * len(cleared) + [row for row in board if row != FULL]
```

`simulate.py` implements this model using the recovered masks and sequence. Its `drop()` path was checked against native dummy actions and against a native single-line-clear prefix. The final accepted replay was also checked directly with the challenge binary, rather than relying only on this model.

---

## 4. Scoring and combo rules

The VM action routine updates shared state after each placement. The important fields include:

| Shared offset | Meaning |
|---|---|
| `+0x1300` | Number of actions processed |
| `+0x1308` | Cumulative score |
| `+0x1310` | Cumulative cleared lines |
| `+0x1318` | Current consecutive-clear combo |
| `+0x1340` | Next checkpoint action threshold |
| `+0x1350` | Number of accepted checkpoints |
| `+0x1360` | Checkpoint/error flag |
| `+0x1368` | Finalizer-started indicator |
| `+0x1370` | Final success indicator |

For a placement clearing `k` lines, the recovered scoring rule is:

```text
if k == 0:
    combo = 0
    gain = 0
else:
    combo += 1
    base = 100 if k == 1
           300 if k == 2
           500 if k == 3
           800 otherwise
    gain = base + 50 * (combo - 1)

score += gain
total_lines += k
```

The combo therefore counts consecutive **actions** that clear at least one line. A non-clearing action resets it to zero.

For example, the accepted first segment has:

- Action 5: one line, combo 1, gain 100.
- Action 8: one line after a non-clearing action, combo 1, gain 100.
- Action 9: one line immediately after action 8, combo 2, gain `100 + 50 = 150`.

The cumulative score after action 9 is consequently `100 + 100 + 150 = 350`.

---

## 5. Checkpoint data and the final gate

The serialized checkpoint blob is `serialized_checkpoint.bin`, exactly `0x110` bytes long. Its header contains:

```text
magic:              TETCHK1\0
version:            2
seeds:              0x1ceb00da, 0x5eed1234
target score:       850
action count:       30
checkpoint count:   3
```

The three target boards are stored at `0x80 + 0x28 * checkpoint`, with 20 little-endian 16-bit rows per board. The trailing values decode as:

| Checkpoint | After piece count | Last zero-based action | Cumulative score | Cumulative lines | Serialized auxiliary value |
|---:|---:|---:|---:|---:|---:|
| 0 | 10 | 9 | 350 | 3 | 2 |
| 1 | 20 | 19 | 550 | 5 | 0 |
| 2 | 30 | 29 | 850 | 8 | 0 |

In the accepted run, the corresponding combo values are also `2`, `0`, and `0`.

The nonzero target rows are:

```text
checkpoint 0:
  row 17 = 0x0008
  row 18 = 0x030a
  row 19 = 0x028e

checkpoint 1:
  row 15 = 0x0040
  row 16 = 0x00c0
  row 17 = 0x01ff
  row 18 = 0x03fb
  row 19 = 0x02ff

checkpoint 2:
  row 12 = 0x0001
  row 13 = 0x0001
  row 14 = 0x000b
  row 15 = 0x000f
  row 16 = 0x030f
  row 17 = 0x03ce
  row 18 = 0x03fb
  row 19 = 0x02ff
```

All unlisted rows are zero.

The native post-action trace of the accepted replay shows the checkpoint counter advancing at the expected boundaries:

```text
after action 10: cpcount=1, err=0
after action 20: cpcount=2, err=0
after action 30: cpcount=3, err=0, finalstarted=1, finalsuccess=1
```

The final path requires 30 actions, no checkpoint error, three accepted checkpoints, and a score equal to the target at shared offset `+0x1100` (850). It then derives key and IV material in shared memory and reaches the AES-CTR decryption path. The recovered crypto routine at `0x155d0` is AES-256-CTR; the final ciphertext is 16 bytes:

```text
e597f6b8496fb4330991cfb840268523
```

The checkpoint blob also contains opaque digest material used by the native checkpoint path. Rather than guessing that algorithm, I used the unmodified challenge as a fast validation oracle after generating candidates. This was important because matching the public board and score alone did not guarantee acceptance.

---

## 6. Constraining the search

A naïve search has up to 40 rotation/column choices per action, and ten-action segments still produce millions of board states. An early unconstrained bidirectional attempt grew to millions of reverse states and was abandoned.

The checkpoint deltas provide much stronger constraints. For the accepted path, the line-clear schedules are:

```text
actions  0.. 9: 0 0 0 0 0 1 0 0 1 1
actions 10..19: 0 0 0 0 0 0 1 0 1 0
actions 20..29: 0 0 1 0 1 0 1 0 0 0
```

Here `1` means that the action clears exactly one line and `0` means that it clears none. These schedules produce the required score and line deltas:

- Segment 0: three singles, with the last two consecutive, giving `100 + 100 + 150 = 350` points and three lines.
- Segment 1: two isolated singles, giving 200 additional points and two lines.
- Segment 2: three isolated singles, giving 300 additional points and three lines.

I enumerated candidate clear schedules consistent with the checkpoint values, then solved each resulting board-constrained segment with meet-in-the-middle search:

1. Split the ten actions into two groups of five.
2. Enumerate forward from the initial board (empty for segment 0, or the previous target board).
3. Enumerate backward from the target board. For a reverse step with `k` clears, generate possible pre-clear boards by inserting `k` full rows, remove a candidate piece mask, and verify the transition with the forward drop function.
4. Join states with identical packed boards at the midpoint.

A board was packed into four 64-bit words (20 rows × 10 bits = 200 bits) for use as a hash key.

### Preserving histories

The first version kept only one action path per board. That found a replay with the correct final public board, 850 points, eight lines, and combo zero, but the binary rejected its third checkpoint.

The search was changed to use a multimap so that distinct action histories leading to the same board were retained. For the final matching schedule, this produced 1,024 final-segment candidates. Testing them with the native binary stopped at candidate 856, which passed all checkpoints and printed the flag. The candidate number is just an identifier from my search output, not part of the challenge format.

---

## 7. Accepted replay

The following is the exact contents of `solution.replay`:

```text
0 0 0
1 0 0
2 2 2
3 1 1
4 0 5
5 0 7
6 2 4
7 1 7
8 1 3
9 3 8
10 0 4
11 1 0
12 0 5
13 0 0
14 3 3
15 0 7
16 1 2
17 0 4
18 0 6
19 1 6
20 0 4
21 0 0
22 3 8
23 0 6
24 1 2
25 0 8
26 3 0
27 1 0
28 1 1
29 1 3
```

Its SHA-256 is:

```text
a623fe9b69bea4610e863bf57cba4578b9f22005b63293c4d110a6c6c51b1d26
```

### Per-action score trace

`type` is the recovered piece type, not the replay's sequential piece index. `gain` is the score added by that action.

| Index | Type | Rotation | x | Lines cleared | Combo | Gain | Total score | Total lines |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 2 | 5 | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| 3 | 3 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| 4 | 4 | 0 | 5 | 0 | 0 | 0 | 0 | 0 |
| 5 | 6 | 0 | 7 | 1 | 1 | 100 | 100 | 1 |
| 6 | 2 | 2 | 4 | 0 | 0 | 0 | 100 | 1 |
| 7 | 3 | 1 | 7 | 0 | 0 | 0 | 100 | 1 |
| 8 | 0 | 1 | 3 | 1 | 1 | 100 | 200 | 2 |
| 9 | 6 | 3 | 8 | 1 | 2 | 150 | 350 | 3 |
| 10 | 2 | 0 | 4 | 0 | 0 | 0 | 350 | 3 |
| 11 | 5 | 1 | 0 | 0 | 0 | 0 | 350 | 3 |
| 12 | 4 | 0 | 5 | 0 | 0 | 0 | 350 | 3 |
| 13 | 1 | 0 | 0 | 0 | 0 | 0 | 350 | 3 |
| 14 | 6 | 3 | 3 | 0 | 0 | 0 | 350 | 3 |
| 15 | 2 | 0 | 7 | 0 | 0 | 0 | 350 | 3 |
| 16 | 5 | 1 | 2 | 1 | 1 | 100 | 450 | 4 |
| 17 | 4 | 0 | 4 | 0 | 0 | 0 | 450 | 4 |
| 18 | 0 | 0 | 6 | 1 | 1 | 100 | 550 | 5 |
| 19 | 3 | 1 | 6 | 0 | 0 | 0 | 550 | 5 |
| 20 | 1 | 0 | 4 | 0 | 0 | 0 | 550 | 5 |
| 21 | 5 | 0 | 0 | 0 | 0 | 0 | 550 | 5 |
| 22 | 2 | 3 | 8 | 1 | 1 | 100 | 650 | 6 |
| 23 | 4 | 0 | 6 | 0 | 0 | 0 | 650 | 6 |
| 24 | 3 | 1 | 2 | 1 | 1 | 100 | 750 | 7 |
| 25 | 1 | 0 | 8 | 0 | 0 | 0 | 750 | 7 |
| 26 | 6 | 3 | 0 | 1 | 1 | 100 | 850 | 8 |
| 27 | 0 | 1 | 0 | 0 | 0 | 0 | 850 | 8 |
| 28 | 3 | 1 | 1 | 0 | 0 | 0 | 850 | 8 |
| 29 | 0 | 1 | 3 | 0 | 0 | 0 | 850 | 8 |

All three checkpoint boards match the serialized targets exactly.

---

## 8. Verification

From the workspace directory:

```bash
cd /home/user/tetris
./challenge --replay solution.replay
```

The clean verification run exited with status 0 and printed:

```text
TETRIS headless replay
pieces=30 score=850 lines_total=8 combo=0
board:
..........
..........
..........
..........
..........
..........
..........
..........
..........
..........
..........
..........
#.........
#.........
##.#......
####......
####....##
.###..####
##.#######
########.#
flag=flag{vmception!}
```

A second clean run produced the same result. No debugger, forced branch, or modified binary is needed to reproduce it.

---

## 9. Useful artifacts

| File | Purpose |
|---|---|
| `solution.replay` | Accepted 30-action replay |
| `verified_solution.out`, `recheck.out` | Clean native verification output |
| `accepted_analysis.out` | Generated per-action score and checkpoint analysis |
| `accepted_shared_trace.out` | Native post-action shared-state trace |
| `simulate.py` | Recovered masks, sequence, and hard-drop simulator |
| `post_init.bin` | Decoded initialization data |
| `serialized_checkpoint.bin` | Exact serialized checkpoint targets |
| `vm_full.bin` | Dumped 128 KiB VM image |
| `vm_dis.py`, `vm_emulate.py` | VM disassembler and provisional interpreter |
| `vm_listing_0x10000.txt` | Recovered action-routine listing |
| `constrained.cpp` | Schedule-constrained meet-in-the-middle search |
| `constrained_multi.cpp` | Multi-path version preserving distinct histories |
| `test_final_candidates.py` | Native candidate-validation driver |

## 10. Main lessons

1. **The visible score is only part of the objective.** The designated run also has checkpoint boards and native checkpoint state.
2. **Trace the actual execution path.** The action service reenters a VM, and native callbacks are essential to the complete behavior.
3. **Use semantic constraints before brute force.** Score, line, and combo deltas reduce the search dramatically.
4. **Do not deduplicate solely by visible state.** Different histories can be indistinguishable on the board but distinguishable to the checker.
5. **Validate with the target binary.** The final accepted replay was confirmed by clean native executions, not just by the simulator.
