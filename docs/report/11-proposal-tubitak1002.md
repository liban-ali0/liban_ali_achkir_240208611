# Research Project Proposal: TÜBİTAK 1002-A (brief Task 2.B)

> **Eligibility: read this first, and confirm with the instructor.** The programme page
> requires the project leader (yürütücü) of a 1002-A project to hold a doctorate and be
> full-time staff of the proposing institution, or to be a doctoral student who has passed the
> qualification exam and reached the thesis stage. A master's student cannot lead the project
> but can take part as a scholarship holder (bursiyer); researchers (araştırmacı) must be
> full-time staff. The brief says "we also can be advisor in some of the projects". One way
> this draft can be used is therefore with the course instructor as project leader or advisor
> and the student as scholarship holder or, if eligible, researcher. That is an option, not a
> decision made here: **the student has to ask the instructor** whether he is willing, in which
> role, and whether the report may show a draft instead of a submission. The names and roles in
> the tables below are left generic ("yürütücü", "bursiyer") for that reason. The alternative
> the brief names, COMCEC, is assessed in section 8.

Draft for the student to enter in the application system. Written in English with the Turkish
section titles of the 1002-A form beside them; the form itself is filled in Turkish or English
as the system allows. Section 7 says how to submit and what to screenshot. Nothing here has
been submitted.

**Programme facts used (checked on 2026-12-24).** From the programme page on tubitak.gov.tr
(1002-A Hızlı Destek Modülü): support ceiling 150 000 TL per year including scholarships (value
stated as valid from 1 February 2026); duration at most 12 months; applications accepted all
year; no project incentive premium (PTİ) for the project team; online application through
ARDEB-PBS (`https://ardeb-pbs.tubitak.gov.tr/`) with an ARBİS account; documents: Başvuru
Formu, EK-1 Kaynaklar, EK-2 Bütçe ve Gerekçesi, Fikri Mülkiyet Hak Sahipliği Protokolü, Veri
Yönetim Planı. The section headings below, the 12-page limit (without the two annexes) and the
Arial 9 rule come from a university research office guide to the 1002-A form (dated July 2025),
not from the form itself: **check them against the current form in PBS before filling it in**
(earlier versions of the form called section 1 "Özgün Değer" and section 4 "Yaygın Etki").
1002-B (Acil Destek Modülü) is the module for urgent topics and is not the right one here.

---

## Title (Proje Başlığı)

Measured Deadline and Availability Guarantees for a Zero-Trust Payment-to-Actuation Bridge
between Banking IT and Smart-City OT under Distributed Denial of Service

Turkish working title: *Dağıtık Hizmet Engelleme Saldırıları Altında Bankacılık BT ve Akıllı
Şehir OT Ağları Arasındaki Sıfır Güven Tabanlı Ödeme-Eyleyici Köprüsü için Ölçülmüş Gecikme ve
Erişilebilirlik Güvenceleri* (to be reviewed by the student).

## Abstract (Özet)

The abstract of `10-abstract.md`, unchanged. Keywords (Anahtar Kelimeler): IT/OT integration,
smart city, zero trust, denial of service, capability tokens, tamper-evident logging.

## 1. Scientific Quality (Bilimsel Nitelik)

### 1.1 Importance of the topic and scientific quality (Konunun Önemi ve Projenin Bilimsel Niteliği)

Payment platforms increasingly trigger physical actions in cities: an EV charger unlocks after
payment, a transit gate opens, a meter is throttled. The command path therefore joins a public,
high-exposure financial API to a control network whose first requirement is availability and
timing (NIST SP 800-82 Rev. 3). Zero-trust architecture (NIST SP 800-207) and the zones and
conduits of IEC 62443 say how to segment such a system, and surveys describe the threats to
smart-city and charging infrastructure (Cui et al. 2018; Garofalaki et al. 2022). What is rarely
reported is measurement: how much latency the full chain of authentication, capability checks,
replay protection and durable audit adds to an actuation, and whether an emergency path really
stays available while the public side is flooded. Basta et al. (2022) note that the effect of
micro-segmentation is seldom quantified.

A Java prototype built in the course project gives a starting point. On a single host it adds
no measurable latency under normal load (p95 16.2 ms at 200 requests/s) and blocks 19 of 19
scripted attacks, but it also exposes three open problems that this project addresses:

1. Per-address rate limiting collapses when the flood is distributed: with the flood spread
   over 64 addresses, 71 % of legitimate requests were refused (single run, dev profile).
2. Under an HTTP flood the 250 ms deadline was missed in one of three runs (412.5 ms p95),
   because admission pays the TLS handshake of every attacker connection.
3. The audit witness shares a physical host with the system it witnesses, and records after the
   last checkpoint are protected by the hash chain only.

**Research question.** Can a payment-to-actuation bridge on commodity hardware keep a 250 ms
p95 actuation deadline and 99.5 % availability of its emergency path under a distributed flood,
while refusing less than 1 % of legitimate users, and what does each defence layer contribute?

**Hypothesis.** Admission that separates authenticated sessions from anonymous traffic, together
with connection-level filtering in front of the process and a priority path that shares no
queue with the public path, meets all three targets; per-address limiting alone does not.

### 1.2 Aim and objectives (Amaç ve Hedefler)

Aim: to turn the single-host prototype into a measured, multi-host reference design for
payment-driven actuation and to publish the measurements.

- O1. A three-host test bed (attacker, bridge, witness) with hardware-separated audit storage;
  all experiments scripted and repeatable.
- O2. Session-aware admission: at most 1 % of legitimate requests refused and p95 at most
  250 ms under a flood from at least 1 000 source addresses.
- O3. Emergency Override and telemetry availability of at least 99.5 % in every flood scenario,
  measured with at least 10 runs of 120 s per scenario and reported with confidence intervals.
- O4. A machine-checked model of the command, replay and reconciliation rules that proves
  at-most-once actuation and release-only-on-proof, or exhibits a counterexample.
- O5. An open data set and artefact (code, scripts, captures) and one peer-reviewed paper.

## 2. Method (Yöntem)

Experimental systems research with one controlled variable per experiment. Independent
variables: defence configuration (baseline; edge limits; session-aware admission; priority
path), attack type (SYN, UDP, HTTP, combined), number of attack sources (1 to 1 000 or more) and
offered legitimate load. Dependent variables: p50/p95/p99 actuation latency at the client,
share of legitimate requests refused, availability of the emergency path measured by an
external probe on a fixed timetable (a late probe counts as a failure), and CPU cost per
defence. Each condition is run at least 10 times; medians and bootstrap confidence intervals
are reported; baseline and hardened runs use the same seeded workload. Attack traffic stays
inside an isolated laboratory network.

- WP1 (İP1) Multi-host test bed. Three machines and a managed switch reproduce the five zones
  with VLANs, ACLs and priority queuing; the witness runs on its own machine. Output: test bed
  and repetition of the prototype's baseline measurements across real links.
- WP2 (İP2) Session-aware and connection-level admission. Authenticated sessions get their own
  budget; anonymous traffic is limited per source and globally; connection-level filtering
  moves in front of the TLS handshake. Compared against the token-bucket baseline.
- WP3 (İP3) Audit witness on separate hardware. Checkpoint interval against latency; a
  tree-based log with consistency proofs (Crosby and Wallach 2009) against the present hash
  chain; measurement of the window in which records are unattested.
- WP4 (İP4) Formal model. The envelope, replay guard and reconciliation state machine are
  modelled and checked for the two invariants; findings are fed back into the code.

## 3. Project Management (Proje Yönetimi)

### 3.1 Work-time schedule (İş-Zaman Çizelgesi), 12 months

| WP | Who | M1-2 | M3-4 | M5-6 | M7-8 | M9-10 | M11-12 |
|---|---|---|---|---|---|---|---|
| İP1 Test bed | bursiyer, yürütücü | X | X | | | | |
| İP2 Admission | bursiyer | | X | X | X | | |
| İP3 Witness | bursiyer | | | X | X | X | |
| İP4 Formal model | yürütücü, bursiyer | | | | X | X | X |

(Literature review, report writing, publication and procurement are not work packages in the
1002-A form and are therefore not listed.)

### 3.2 Success criteria (Başarı Ölçütleri)

| WP | Criterion | Contribution to project success (%) |
|---|---|---|
| İP1 | All five zones on separate links; baseline results reproduced within the run-to-run spread | 20 |
| İP2 | Legitimate requests refused at most 1 %, p95 at most 250 ms, with at least 1 000 attack sources | 35 |
| İP3 | Witness on separate hardware; unattested window measured; tampering detected in every test case | 25 |
| İP4 | Both invariants proved or a counterexample documented and fixed | 20 |

### 3.3 Risk management (Risk Yönetimi)

| WP | Risk | Plan B |
|---|---|---|
| İP1 | Hardware arrives late or is not funded | Run the zones as virtual machines on two existing hosts; the separation of the witness is kept |
| İP2 | The 1 % target is not reachable against 1 000 sources | Report the measured frontier (refused share against flood size) as the result; the research question is answered either way |
| İP2 | Flood generation is limited by the attacker machine | Use several source machines or kernel-level packet generation; state the achieved rates |
| İP3 | The tree-based log costs more latency than the budget allows | Keep the hash chain and shorten the checkpoint interval; report the trade-off |
| İP4 | The full protocol is too large for the model checker | Model replay guard and reconciliation separately with bounded parameters |

## 4. Outputs, Impact and Gains (Çıktı, Etki ve Kazanımlar)

| Output or impact | Who benefits | When |
|---|---|---|
| Open-source reference implementation and test bed scripts | researchers, municipal IT and payment providers | 0-12 months |
| Data set of latency and availability under flood, with captures | researchers | 6-12 months |
| One conference or journal paper; one thesis chapter | scientific community; the scholarship holder | 12 months and after |
| Training of one graduate researcher in network security measurement | the student, the university | 0-12 months |
| Design guidance for payment-driven actuation (EV charging, transit) | operators and regulators | after the project |

## Annex 1: References (EK-1 Kaynaklar)

Use the entries of `docs/paper/refs.bib` that are cited above (rose2020zta, stouffer2023ot,
iec62443-3-2, cui2018smartcity, garofalaki2022ocpp, basta2022microseg, crosby2009logging,
zargar2013ddos, tripathi2021appdos), formatted as TÜBİTAK's bibliography note requires.

## Annex 2: Budget and justification (EK-2 Bütçe ve Gerekçesi)

Ceiling: 150 000 TL including scholarship. **The amounts are indicative planning figures, not
quotations**; the yürütücü replaces them with current prices and the scholarship rate that
applies to the student's status.

| Line (form heading) | Item | Indicative amount (TL) | Justification |
|---|---|---|---|
| Burs | One master's scholarship holder, 9 months | 67 500 | Builds the test bed and runs the experiments (İP1 to İP3). Calculated at 7 500 TL per month, the lower of the two master's ceilings shown on the programme page; adjust to the student's status |
| Makine-Teçhizat | Two small-form-factor PCs and one managed switch with VLAN and QoS support | 45 000 | Separate attacker, bridge and witness hosts; real links instead of loopback (İP1, İP3) |
| Sarf | Cabling, storage media | 5 000 | Test bed and capture storage |
| Hizmet Alımı | Cloud virtual machine rental | 12 000 | Deployment and reachability observation outside the laboratory; never used as an attack target |
| Seyahat | One national conference | 15 000 | Presentation of the results |
| **Total** | | **144 500** | below the 150 000 TL ceiling |

---

## 7. How to submit and what to screenshot (for the student)

The brief asks for the abstract and a "submission/draft screenshot" in the report. The student
does this; no submission has been made on the student's behalf.

1. Ask the instructor who the yürütücü can be and in which role the student takes part (see
   the eligibility note at the top). Nothing below can be done before this is settled.
2. Create or update the ARBİS record (`https://arbis.tubitak.gov.tr/`), then log in to
   ARDEB-PBS (`https://ardeb-pbs.tubitak.gov.tr/`) and start a new 1002-A application.
3. Download the current application form from the system or the programme page and transfer
   the sections above into it, in the form's own headings. Check the page and font limits.
4. Fill the online steps (title, abstract, keywords, personnel, budget) and upload the form and
   the annexes. Saving without final approval leaves the application as a draft.
5. Screenshot, with the date visible: the application list showing the project title and its
   state (draft or submitted), and the abstract page. Save it as
   `docs/paper/shots/s13-proposal.png` (placeholder S13 of the report) and fill placeholder T34
   with the state, date and, if submitted, the application number.
6. If the system does not let the student open a draft (eligibility), screenshot the completed
   form document instead and say in the report that it is a prepared draft that was not entered
   in the system. Do not describe a draft as a submission.

## 8. The alternative named in the brief: COMCEC Project Funding

Checked on the programme page (`https://programs.comcec.org/project-funding/`) on 2026-12-24.
Proposals are submitted by relevant public institutions of COMCEC member countries that take
part in the related working group, or by OIC institutions, and are processed through the
working group's national focal point in an online submission system; the page does not provide
for applications by individuals. Projects must fall into one of the cooperation areas
(agriculture, finance, poverty alleviation, transport and communication, tourism, trade,
digital transformation, SMEs) and the sectoral themes announced with the yearly call, which
the page says is issued in September; implementation lasts at most seven months. Fit: the
topic (secure payment-driven city services) could be placed under digital transformation or
finance, and a member country may apply alone. The obstacle is the applicant: it would have to
be a public institution (for example the university, if it is eligible for the working group)
acting through the focal point, with capacity-building activities for member countries rather
than a single-laboratory experiment. For an individual course project 1002-A is the closer
match; COMCEC is worth raising with the instructor only if the university already takes part
in a COMCEC working group. Whether to pursue either is the student's and the instructor's
choice.
