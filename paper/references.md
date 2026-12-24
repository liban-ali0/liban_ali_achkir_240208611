# Reference verification ledger

The bibliography itself is `references.bib`; sections cite by key (`[@key]`). IEEE numbers are
assigned by first appearance when the paper is assembled. This file records what has been
checked for each entry.

**Metadata** column: **S** = confirmed by web search in the writing session (2026-12-24);
**U** = confirmed independently by the user's review (2026-12-24); **M** = from memory, still to
be checked on the publisher page.
**Full text** column: whether the claims made about the source in the paper were checked against
the publication itself. **Abstract** = checked against the abstract or the publisher's summary
only. **No** = not yet checked; the claim rests on general knowledge of a well-known source.

| Key | Metadata | Full text | Open points |
|---|---|---|---|
| rose2020zta | U (DOI) | No | Check the wording of the zero-trust definition in Section 2 of the publication. |
| chandramouli2023zta | S | Abstract | Check the description of identity-tier and network-tier policies. |
| syed2022zta | S, U | Abstract | |
| basta2022microseg | S, U | Abstract | Fourth author (A. Walker) and 7 pages confirmed by search. |
| stouffer2023ot | S | No | Check the statements on OT availability and timing, and on segmentation. |
| cisa2026ztot | S (date, agencies) | No | Not read. Cited only for its existence and stated purpose. |
| zanasi2022zt | S, U | Abstract | |
| iec62443-3-2 | S, U | Abstract | Edition 1.0, June 2020. Cited for partitioning into zones and conduits. No compliance is claimed. |
| iec62443-3-3 | S (title, date) | No | Cited for system security requirements only. Not cited in the text at present; keep or drop at assembly. |
| cui2018smartcity | S, U | Abstract | |
| garofalaki2022ocpp | S, U | Abstract | |
| oca2026ocpp16sec | S | Abstract | Publisher's page summary only. |
| bernstein2012ed25519 | M | No | Confirm DOI, volume and pages. |
| rfc8032, rfc2104, rfc4303, rfc8446, rfc4987 | M | No | Standard RFCs; confirm month and authors on rfc-editor.org. |
| rfc9846 | S | Abstract | July 2026; obsoletes RFC 8446. |
| hardy1988deputy | M | No | Confirm DOI and pages. |
| birgisson2014macaroons | M | No | |
| wahbe1993sfi | M | No | Confirm DOI and pages. |
| payer2021ss3p | S, U | No | Edition 0.37, July 2021, used provisionally. **Confirm the edition used in the course.** |
| shostack2014threat | S (ISBN, year) | No | |
| zargar2013ddos | M | No | Confirm DOI. |
| tripathi2022appdos | S, U | Abstract | |
| zhang2025ddos | S (authors, pages), U (vol. 27, no. 1, 2025) | Abstract | Volume and issue come from the user's check; the search confirmed pages 353 to 371 only. |
| schneier1999logs | M | No | Confirm DOI. The paper's forward-security claim should be checked against the text. |
| crosby2009logging | S | Abstract | |

## Counts

29 entries. 12 date from 2021 or later (chandramouli2023zta, syed2022zta, basta2022microseg,
stouffer2023ot, cisa2026ztot, zanasi2022zt, garofalaki2022ocpp, oca2026ocpp16sec, rfc9846,
payer2021ss3p, tripathi2022appdos, zhang2025ddos). The user's target is 25 to 35 references with
more recent applied and experimental work; the later sections should add measured studies.

## Candidates not yet cited

- C. Zanasi, S. Russo, and M. Colajanni, "Flexible zero trust architecture for the cybersecurity of industrial IoT infrastructures," *Ad Hoc Netw.*, 2024, doi: 10.1016/j.adhoc.2024.103414 (author list not confirmed).
- A recent measured study of DoS isolation or priority queuing (for Sections VI and VIII).
- A recent measured comparison of signature schemes (for the trade-off analysis).
