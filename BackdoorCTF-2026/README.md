# BackdoorCTF 2026

BackdoorCTF 2026 ran from **19 to 20 December 2026 (UTC)** and was organized by **InfoSecIITR** ([official site](https://backdoor.infoseciitr.in/), [CTFtime](https://ctftime.org/event/3472/)). This folder contains nine challenge write-ups from the event, played with team [3p1t0m3](https://ctftime.org/team/426943). Each write-up preserves the challenge details, exploitation steps, flags, and evidence notes from its source.

## Challenges

| Challenge | Category | Points | Flag | Write-up |
|---|---|---:|---|---|
| Clearloom | Web / crypto | Not stated | `flag{th3_cl34n_r00m_w4s_n3v3r_cl34n}` | [Clearloom_Writeup.md](Clearloom_Writeup.md) |
| fun-n-games | Reverse engineering | 486 | `flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}` | [Fun_n_Games_Writeup.md](Fun_n_Games_Writeup.md) |
| Gift Wrapper | Web / browser side channels | Not stated | `flag{lbszskyritk}` | [Gift_Wrapper_Writeup.md](Gift_Wrapper_Writeup.md) |
| Out of Scope | Misc | 462 | `flag{c2p4_k3str3l_bl1nd_sp0t_715m}` | [Out_of_Scope_Writeup.md](Out_of_Scope_Writeup.md) |
| SnipStash | Web / client-side prototype pollution / XSS | Not stated | `flag{the_more_you_larp_the_less_you_larp}` | [SnipStash_Writeup.md](SnipStash_Writeup.md) |
| Tetris | Reverse engineering | 500 | `flag{vmception!}` | [Tetris_Writeup.md](Tetris_Writeup.md) |
| Up to Date | Forensics | Not stated | `flag{c6d90a4f92a42f731071b09c7cec707f49dc4e67247d6079c012853840a6516e}` | [Up_to_Date_Writeup.md](Up_to_Date_Writeup.md) |
| WrapVault | Web | 477 | `flag{wr4pv4ul7_y0ur_y34r_1n_r3v13w}` | [WrapVault_Writeup.md](WrapVault_Writeup.md) |
| Your Year in Fraud | zkML soundness exploit (exact category not stated in source) | Not stated | `flag{fraud_in_zkML_or_was_it}` | [Your_Year_in_Fraud_Writeup.md](Your_Year_in_Fraud_Writeup.md) |

## Important notes

- Categories, points, and solve counts are taken from each write-up's source. Fields marked **Not stated** were not recorded at solve time, and the event's [CTFtime task list](https://ctftime.org/event/3472/tasks/) has no archived tasks to cross-check against.
- Where solve counts were recorded: **Out of Scope** showed 141 solves at solve time; **fun-n-games** had 86 solves.
- Several write-ups reference supporting artifacts (solve scripts, logs, replay files, captured evidence) by relative link — for example `solution.replay`, `ADMIN_CORE.json`, and `lab/exploit_final_readable.js`. Those files are not included in this repository, so those links do not resolve here.
- Flags use the event's `flag{...}` format and are preserved exactly as recovered and verified.
- **Your Year in Fraud**'s write-up states its theme (zkML soundness) but not an official category, so that field is described rather than guessed. Its oracle transcript is quoted in the write-up.
- **WrapVault** notes that the server source was unavailable; its statements about session latching and rendering behavior come from controlled HTTP/browser observations.
