# The First Photograph

**EyesOpenCTF 2026 | forensics01 | 100 points | F-05**

| Field | Detail |
|---|---|
| CTF | EyesOpenCTF 2026 |
| Category | Forensics (`forensics01`) |
| Points | 100 |
| Challenge ID | F-05 |
| Artifact | `Samuel_Photo.png` (695,291 bytes) |
| Recovered flag | `EOCON{3xif_data_4nd_m4gic_numb3r_1s_m4tt3r}` |

**Scope:** Flag extraction from `Samuel_Photo.png`. The solution combines a Base64-encoded metadata fragment with text revealed after repairing the PNG signature.

## 1. Inspect the original file

The downloaded file was 695,291 bytes. Although named `.png`, it was identified as generic data. Its first eight bytes were:

```text
Original: 89 45 4F 43 0D 0A 1A 0A   (.EOC....)
Expected: 89 50 4E 47 0D 0A 1A 0A   (.PNG....)
```

The PNG magic bytes had been altered: `EOC` replaced `PNG`. The remaining file contained recognizable PNG chunks, including `IHDR`, `iTXt`, `IDAT`, and `IEND`.

## 2. Recover part one from metadata

Inspecting printable strings or PNG text chunks revealed an XMP metadata field named `Iptc4xmpCore:Location` containing:

```text
RU9DT057M3hpZl9kYXRhXzRuZF8
```

Base64-decoding that field, with padding restored, produced the first fragment:

```python
import base64

s = 'RU9DT057M3hpZl9kYXRhXzRuZF8'
print(base64.b64decode(s + '=' * (-len(s) % 4)).decode())

# EOCON{3xif_data_4nd_
```

The **Software** metadata also contained `EOCON{F4ke_Fl4g_hahaha}`. This was an explicitly labeled decoy, not the recovered answer.

## 3. Repair the signature and reveal part two

Preserve the original evidence and write a separate repaired image. Replace only its first eight bytes with the standard PNG signature:

```python
from pathlib import Path

data = Path('Samuel_Photo.png').read_bytes()
Path('Samuel_Photo_repaired.png').write_bytes(
    b'\x89PNG\r\n\x1a\n' + data[8:]
)
```

Opening the repaired image revealed text across its top edge:

```text
Part2: m4gic_numb3r_1s_m4tt3r}
```

![Repaired photograph showing the Part 2 fragment across its top edge](assets/The_First_Photograph_Part2.png)

*Embedded evidence image extracted from the source PDF.*

## 4. Assemble the accepted flag

Concatenate the decoded metadata fragment and the visible second fragment. Preserve the `EOCON` prefix:

```text
EOCON{3xif_data_4nd_m4gic_numb3r_1s_m4tt3r}
```

**Validation:** The competitor submitted this flag and confirmed that the challenge accepted it.
