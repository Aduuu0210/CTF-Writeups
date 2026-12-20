# EyesOpenCTF 2026

This folder contains seven challenge write-ups converted from the supplied PDFs to Markdown. Each write-up preserves the artifact details, recovery commands or scripts, flags, and validation notes from its source. Played with team [3p1t0m3](https://ctftime.org/team/426943).

## Challenges

| Challenge | Category | Points | Recovered / final flag | Write-up |
|---|---|---:|---|---|
| The Courier’s List | Network analysis / forensics | 200 | `EOC{echo_lumen_5y5shgub}` | [Couriers_List_Writeup.md](Couriers_List_Writeup.md) |
| Memory of Janus | Not stated in source; strings + ROT13 | Not stated | `EOC{pine_comet_ufvujyx2fz}` | [Janus_Flag_Extraction_Writeup.md](Janus_Flag_Extraction_Writeup.md) |
| Seven Missing Minutes | Forensics | 400 | `EOC{flint_maple_jcycpmjfx}` | [Seven_Missing_Minutes_Writeup.md](Seven_Missing_Minutes_Writeup.md) |
| The First Photograph | Forensics (`forensics01`) | 100 | `EOCON{3xif_data_4nd_m4gic_numb3r_1s_m4tt3r}` | [The_First_Photograph_Writeup.md](The_First_Photograph_Writeup.md) |
| The Last Warning | Forensics (`forensics02`) | 100 | `EOCON{0v3er_0bs3rv4t10n_1s_7h3_k3y}` | [The_Last_Warning_Writeup.md](The_Last_Warning_Writeup.md) |
| The Observer Test | Reverse engineering (REV), MEDIUM | 200 | `EOC{maple_onyx_jvv8uz3hr}` | [The_Observer_Test_Writeup.md](The_Observer_Test_Writeup.md) |
| The Office of Silence | Forensics | 400 | `EOC{blade_crane_bd4g2qrk29}` | [The_Office_of_Silence_Writeup.md](The_Office_of_Silence_Writeup.md) |

## Important notes

- **Seven Missing Minutes** has two different values: `EOC{comet_forge_y24stehpp9}` is the intermediate SIEM log flag, while `EOC{flint_maple_jcycpmjfx}` is the final CTFd flag.
- Flag prefixes are challenge-specific. Preserve **`EOC`** versus **`EOCON`** exactly; The Observer Test explicitly uses `EOC`, not `EOCON`.
- **Memory of Janus** does not state an official category or point value in its source PDF, so those fields are marked as not stated rather than guessed.
- **The Office of Silence** names EyesOpenCTF but does not print the year in its source PDF. Its placement under 2026 is inferred from the other write-ups in this collection. Its source also says challenge acceptance was not independently recorded.
- The photograph evidence embedded in **The First Photograph** PDF is preserved at [`assets/The_First_Photograph_Part2.png`](assets/The_First_Photograph_Part2.png).
