# Out of Scope — Misc (462 points) Write-up

**BackdoorCTF 2026 write-up** — played with team [3p1t0m3](https://ctftime.org/team/426943)

**Author:** abaddon  
**Solve count shown:** 141  
**Challenge prompt:** “Everything is in scope.”  
**Challenge artifact:** [Google Drive archive](https://drive.google.com/file/d/1HMmEO4OYCDzX5owFK0-tIlGWF6CnQ108/view?usp=sharing)

## Flag

```text
flag{c2p4_k3str3l_bl1nd_sp0t_715m}
```

The token and plaintext were verified by a successful AES-GCM authentication check. This is the recovered flag for **Out of Scope**.

## Challenge idea

The prompt says everything is in scope, so the linked Drive artifact is part of the challenge even though the archive is named `out_of_scope.7z`. It contains a JPEG with a signed C2PA provenance chain, a custom encrypted vault assertion, and a Kestrel root certificate. The route to the flag is:

1. Trust and inspect the C2PA manifests.
2. Reconstruct the seal token from an APP12 bitplane and two C2PA thumbnails.
3. Solve the assertion's repeated-squaring time-lock.
4. Derive the AES-256 key and authenticate/decrypt the vault.

## 1. Inspect and trust the C2PA chain

Download the linked archive and extract it from an empty working directory:

```bash
7z x out_of_scope.7z
cd out_of_scope
```

The archive contains `evidence.jpg` and `root_ca.pem`. The JPEG carries three manifests. The active manifest is:

```text
urn:c2pa:2e447c18-67e6-4496-b1cd-6e7206c254a5
```

It is titled `sky_plate_export.jpg`, signed by **Export Worker 01**, and contains the custom `org.kestrel.vault` assertion. Its ingredients are `sky_plate_01.jpg` and `sky_detail_plate.png`.

Verify the manifest with the supplied Kestrel root as a trust anchor:

```bash
c2patool evidence.jpg trust \
  --trust_anchors root_ca.pem \
  --trust_list_uri kestrel
```

With C2PA Tool/c2patool v0.29.1, the active manifest's validation state is **Trusted**. The claim signature, assertion hashes, and asset data hash validate. `assertion.dataHash.additionalExclusionsPresent` is informational, not a failure. The detailed and trusted reports are preserved in `research/captures/c2pa-vault/`.

To recreate the detailed report and the two claim thumbnails used below:

```bash
mkdir -p research/captures/c2pa-vault
c2patool evidence.jpg --detailed --output research/c2pa-report
```

Use a fresh output directory for the report; c2patool will not overwrite an existing one. Then extract the active vault assertion and copy the parent/detail thumbnails into the paths expected by the helper scripts:

```bash
python - <<'PY'
import json, shutil
from pathlib import Path

report_dir = Path("research/c2pa-report")
out_dir = Path("research/captures/c2pa-vault")
doc = json.loads((report_dir / "detailed.json").read_text())
manifests = doc["manifests"]
active_id = doc["active_manifest"]
assertion = manifests[active_id]["assertion_store"]["org.kestrel.vault"]
(out_dir / "vault-assertion.json").write_text(json.dumps(assertion, indent=2) + "\n")

def manifest_id_for_title(title):
    return next(mid for mid, manifest in manifests.items()
                if manifest.get("claim", {}).get("dc:title") == title)

def copy_claim_thumbnail(title, destination):
    manifest_id = manifest_id_for_title(title).replace(":", "_")
    source = report_dir / manifest_id / "c2pa.assertions" / "c2pa.thumbnail.claim"
    shutil.copy2(source, out_dir / destination)

copy_claim_thumbnail("sky_plate_01.jpg", "parent-thumbnail.claim")
copy_claim_thumbnail("sky_detail_plate.png", "detail-thumbnail.claim")
shutil.copy2(report_dir / "detailed.json", out_dir / "detailed.json")
shutil.copy2(report_dir / "manifest_data.c2pa", out_dir / "manifest_data.c2pa")
PY
```

The official c2patool v0.29.1 Linux release used here is [available on GitHub](https://github.com/contentauth/c2patool/releases/download/v0.29.1/v0.29.1-x86_64-unknown-linux-gnu.tar.gz); its archive SHA-256 was `04f801bf0213ea0bc687a75eecf25ee91ba82d8a1e1cd54b6cfedb8fbfcb5ed3`.

## 2. Recover the seal token from the image layers

The JPEG contains an APP12 `BLND` segment at offset `0x14db1`. After the `BLND` magic and the 16-bit width/height fields, the payload is a packed, row-major, MSB-first 1-bit image measuring **160 × 340** pixels.

A direct comparison of the BLND plane with the detail thumbnail reveals the heading `SEAL TOKEN:` but leaves the value mixed with the galaxy halftone. The C2PA ingredient history supplies the second reference layer:

- The `sky_detail_plate.png` claim thumbnail is 160 × 340.
- The parent `sky_plate_01.jpg` claim thumbnail is 400 × 300.
- The detail ingredient records a crop at `(x=30, y=70, width=340, height=160)` followed by a 90° clockwise rotation.

Crop the parent thumbnail at `(30,70)-(370,230)`, rotate it 90° clockwise, and XOR all three aligned binary layers:

```text
recovered = BLND_plane XOR detail_thumbnail XOR rotated_parent_crop
```

Rotate the result 90° counterclockwise for reading. It reveals the grouped token:

```text
K3Y 9F2A 7C4B
```

The separators are ambiguous in the halftoned image. The exact serialization **`K3Y_9F2A_7C4B`** is confirmed by the AES-GCM tag in the next step.

Recreate the composite with:

```bash
python research/extract_seal_token.py
```

The raw and enlarged composites, source claim thumbnails, and extracted BLND layer are in `research/captures/c2pa-vault/`.

## 3. Solve the repeated-squaring time-lock

The `org.kestrel.vault` assertion provides a 2048-bit composite modulus `N`, a base `a`, and `T = 715,000,000`. The interpretation used is the standard sequential-squaring puzzle:

```text
x_0 = a
x_(i+1) = x_i^2 mod N
```

The OpenSSL helper `research/c2pa_timelock.c` uses Montgomery arithmetic. Its result was checked against `gmpy2` for 100,000 iterations before starting the full computation. The full `T` run completed in **595.9 seconds**, at about **1.20 million squarings per second**.

The endpoint is saved as 617 decimal digits in `research/captures/c2pa-vault/x_T.decimal`.

- SHA-256 of the decimal digits with the trailing newline removed: `a81b03fb0b5a114b720c18899c9a79deabb6984694a3c5e20d49275d6e89e7d6`
- SHA-256 of the file bytes including the trailing newline: `82521485f12191655f9311f33fd980ad5c9cc60c683bace71b3f5fe65ad7b1fa`

Run the computation with:

```bash
python research/run_c2pa_timelock.py
```

It compiles the helper with GCC/OpenSSL if needed and writes `x_T.decimal`. The full calculation takes about ten minutes in this workspace.

## 4. Derive the key and decrypt

The assertion specifies:

```text
key_format = decimal(x_T) + ':' + seal_token
hash       = sha256
cipher     = aes-256-gcm
```

The key is the raw 32-byte SHA-256 digest of the UTF-8 key material:

```python
material = (decimal_x_T + ":" + "K3Y_9F2A_7C4B").encode("utf-8")
key = hashlib.sha256(material).digest()
```

The assertion's 50-byte ciphertext field is parsed as 34 encrypted bytes followed by the 16-byte GCM tag. Using nonce `d28e788770c4ffaa89b7d7b6`, AES-256-GCM `decrypt_and_verify` succeeds. The authenticated plaintext is the flag at the top of this write-up.

Reproduce the decryption with:

```bash
python research/decrypt_c2pa_vault.py
```

The script saves `flag.txt`, `decrypted-plaintext.txt`, `decrypted-plaintext.bin`, and `decryption-verification.txt` under `research/captures/c2pa-vault/`.

## 5. Reproduce the solution

From `/home/user/out_of_scope`:

```bash
python research/extract_seal_token.py
python research/run_c2pa_timelock.py  # about 10 minutes
python research/decrypt_c2pa_vault.py
```

Python dependencies: Pillow, NumPy, and PyCryptodome. The time-lock runner also requires GCC and OpenSSL development libraries. C2PA verification uses c2patool v0.29.1.

## Artifact hashes

| Artifact | SHA-256 |
|---|---|
| `out_of_scope.7z` | `9fa803aa0e0ac2156f54735e3a79b9cc776f1e2bfeeed0a7e8ffabb83872e2f9` |
| `evidence.jpg` | `354d13e628774cf682edd105d2d102eb9dc0b4d48c3a379ceb922535100800df` |
| `root_ca.pem` | `9d309f779af9f5683b886adbb0a316b3302c2083e1d399ce85ccd94b5f8f9c90` |
| `research/captures/c2pa-vault/decrypted-plaintext.bin` | `fd5ab7d5be5af529d87a9bef87a44f65be2fd50f3c960ec27549c2954aaaef03` |

