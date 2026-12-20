# Your Year in Fraud — zkML soundness exploit (solve writeup)

**BackdoorCTF 2026 write-up** — played with team [3p1t0m3](https://ctftime.org/team/426943)

**Flag: `flag{fraud_in_zkML_or_was_it}`**

Oracle transcript (TCP 136.71.32.116:6001, send `proof_final.json` + `END_PROOF`):

```
Proof verifies: True
Committed input matches challenge sample: True
Claimed model output : 21.36291504
Honest model output  : -3.47216797
Output > 21.3          : True
[SUCCESS] ... FLAG: flag{fraud_in_zkML_or_was_it}
```

## The hole

The custom `ezkl` binary (`ghostneuron_public/ezkl`, non-stripped) carries two
deliberate hooks left by the "debloating" pass:

| env var | symbol | effect |
|---|---|---|
| `GHOSTNEURON_DEBLOAT=0` | in `layouts::decompose` (0x8f66e7) | skips the `range_check` of decomposed digits (0x8f678c) |
| `GHOSTNEURON_FORGE=<file>` | `forge_layers` OnceLock (0xa61200) + `leaky_relu` (0xa2bc04) | JSON `{"layers": [[int,...], ...]}` overrides the **ReLU sign tensor** per layer |

In `leaky_relu`:
```rust
sign      = sign(x)            // ±1, itself the sign digit of decompose()
relu_mask = equals(sign, 1)    // 1 iff x >= 0
positive  = x * relu_mask      // the ReLU output
```
`leaky_relu` starts with `lock xadd FORGE_LAYER` (a global call counter), copies
`layers[counter % layers.len()]` and substitutes those values into the `sign`
tensor. Since `relu_mask = (sign == 1)`, one forged 32/16-element vector of `0/1`
gives **full binary control of the ReLU mask of that layer** — even for neurons
whose pre-activation is negative, where the honest mask is forced to 0.
An **empty** layer (`[]`) means "leave this layer honest".

The value is *host-side substituted after* `decompose`, so no gate ties the sign
back to the digit: every multiply/equality constraint in the circuit remains
satisfied (`positive = y * mask` holds by construction), and `ezkl mock` passes.
That is the soundness break — the witness is well-formed, the constraint system
is satisfied, and yet the committed output is not the model's output.

Note the model output portion of the circuit is *not* range-checked
(`ignore_range_check_inputs_outputs`, `decompose` of the output skipped), so
persuading the network to emit a large positive value is enough.

## Attack

1. `{"layers":[[],[],[],M]}` forges only the last ReLU (nodes 6,11,16,22 are the
   four `LEAKYRELU`s; forging is consumed in call order, modulo `layers.len()`).
2. Measure the output as a linear function of the mask: 16 unit masks gave the
   per-neuron gains `y_i·w_i` (best: +17733 for neuron 7) — too small alone.
3. Coordinate ascent (measured output as objective, `gen-witness` as oracle,
   ~112 bits over the 4 layers) reached a local optimum with all four layers
   unclamped and a hand-picked mask set:
   `out = 175005/2^13 = 21.3629150390625 > 21.3`.
4. `gen-witness` (forge active) → `mock` **succeeds** → `prove --check-mode unsafe`
   → `verify` → `true`. The honest input vector is untouched, so the committed
   input still matches the challenge sample.

## Reproduce

```bash
cd ghostneuron_public/circuit
cat forge_best.json        # {"layers": [32 x 0/1, 32 x 0/1, 32 x 0/1, 16 x 0/1]}
export GHOSTNEURON_FORGE=$PWD/forge_best.json
../ezkl gen-witness -D input.json -M network.ezkl -O witness_final.json
../ezkl mock  -W witness_final.json -M network.ezkl                      # succeeded
../ezkl prove -W witness_final.json -M network.ezkl --pk-path pk.key \
       --proof-path proof_final.json --srs-path srs --check-mode unsafe
../ezkl verify -S settings.json --proof-path proof_final.json \
       --vk-path vk.json --srs-path srs                                 # verified: true
```

Artifacts: `circuit/forge_best.json`, `circuit/witness_final.json`,
`circuit/proof_final.json`, mask search in `/home/user/ghost/best_masks.json`.
