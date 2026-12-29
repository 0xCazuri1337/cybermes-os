# PDF Research Processing Manifest — HackTheBox Writeups

**Generated:** 2026-12-03
**Source Directory:** `D:\TeraBoxDownload\HackTheBox-write_ups`
**Mission:** §4.J — Local HackTheBox PDF Collection

---

## Directory Inventory

| Metric | Value |
|---|---|
| Total PDFs discovered | 291 |
| Total size | ~1.1 GB |
| Date range (filenames) | 2023-01-22 |
| Naming pattern | `{number}-{machine}_HTB_Official_writeup_Tamarisk.pdf` |

---

## Processing Status

| Status | Count | Description |
|---|---|---|
| **PENDING** | 291 | Not yet processed |
| **SUCCESS** | 0 | Text extracted, classified |
| **PARTIAL** | 0 | Text extracted, classification incomplete |
| **FAILED** | 0 | Corrupted, encrypted, unsupported |
| **OCR_REQUIRED** | 0 | Image-based PDF needing OCR |
| **SKIPPED** | 0 | Not relevant |

---

## File Index (First 50)

| # | Filename | Size (bytes) | Pages | Status | Machine | Vuln Classes | Classification |
|---|---|---|---|---|---|---|---|
| 1 | 101-Kotarak_HTB_Official_writeup_Tamarisk.pdf | 488,381 | — | PENDING | Kotarak | — | — |
| 2 | 108-Shocker_HTB_Official_writeup_Tamarisk.pdf | 420,819 | — | PENDING | Shocker | — | — |
| 3 | 109-Minion_HTB_Official_writeup_Tamarisk.pdf | 531,459 | — | PENDING | Minion | — | — |
| 4 | 110-Node_HTB_Official_writeup_Tamarisk.pdf | 503,675 | — | PENDING | Node | — | — |
| 5 | 111-Sense_HTB_Official_writeup_Tamarisk.pdf | 216,703 | — | PENDING | Sense | — | — |
| 6 | 112-Enterprise_HTB_Official_writeup_Tamarisk.pdf | 388,171 | — | PENDING | Enterprise | — | — |
| 7 | 113-Tally_HTB_Official_writeup_Tamarisk.pdf | 698,137 | — | PENDING | Tally | — | — |
| 8 | 114-Jeeves_HTB_Official_writeup_Tamarisk.pdf | 417,172 | — | PENDING | Jeeves | — | — |
| 9 | 115-Ariekei_HTB_Official_writeup_Tamarisk.pdf | 625,409 | — | PENDING | Ariekei | — | — |
| 10 | 116-Fulcrum_HTB_Official_writeup_Tamarisk.pdf | 607,590 | — | PENDING | Fulcrum | — | — |
| 11 | 117-Inception_HTB_Official_writeup_Tamarisk.pdf | 717,442 | — | PENDING | Inception | — | — |
| 12 | 118-Bashed_HTB_Official_writeup_Tamarisk.pdf | 357,098 | — | PENDING | Bashed | — | — |
| 13 | 119-FluxCapacitor_HTB_Official_writeup_Tamarisk.pdf | 580,349 | — | PENDING | FluxCapacitor | — | — |
| 14 | 11-Cronos_HTB_Official_writeup_Tamarisk.pdf | 3,477,591 | — | PENDING | Cronos | — | — |
| 15 | 120-CrimeStoppers_HTB_Official_writeup_Tamarisk.pdf | 605,359 | — | PENDING | CrimeStoppers | — | — |
| 16 | 121-Nibbles_HTB_Official_writeup_Tamarisk.pdf | 393,424 | — | PENDING | Nibbles | — | — |
| 17 | 122-Nightmare_HTB_Official_writeup_Tamarisk.pdf | 605,359 | — | PENDING | Nightmare | — | — |
| 18 | 123-Chatterbox_HTB_Official_writeup_Tamarisk.pdf | 285,321 | — | PENDING | Chatterbox | — | — |
| 19 | 124-Falafel_HTB_Official_writeup_Tamarisk.pdf | 642,743 | — | PENDING | Falafel | — | — |
| 20 | 126-Aragog_HTB_Official_writeup_Tamarisk.pdf | 576,420 | — | PENDING | Aragog | — | — |
| 21 | 127-Valentine_HTB_Official_writeup_Tamarisk.pdf | 600,081 | — | PENDING | Valentine | — | — |
| 22 | 128-Bart_HTB_Official_writeup_Tamarisk.pdf | 682,492 | — | PENDING | Bart | — | — |
| 23 | 129-Stratosphere_HTB_Official_writeup_Tamarisk.pdf | 395,265 | — | PENDING | Stratosphere | — | — |
| 24 | 130-Celestial_HTB_Official_writeup_Tamarisk.pdf | 400,557 | — | PENDING | Celestial | — | — |
| 25 | 131-Silo_HTB_Official_writeup_Tamarisk.pdf | 429,287 | — | PENDING | Silo | — | — |
| 26 | 132-Poison_HTB_Official_writeup_Tamarisk.pdf | 589,392 | — | PENDING | Poison | — | — |
| 27 | 133-Rabbit_HTB_Official_writeup_Tamarisk.pdf | 821,847 | — | PENDING | Rabbit | — | — |
| 28-291 | (remaining 264 files) | — | — | PENDING | — | — | — |

---

## Processing Pipeline

### Per-PDF Steps
1. **Identify** — filename, size, page count
2. **Extract** — all readable text (PyMuPDF / pdfplumber)
3. **Inspect** — pages with screenshots, code, terminal output, diagrams
4. **OCR** — for image-based PDFs (Tesseract)
5. **Read Complete** — entire document, not just first pages
7. **Identify** — machine, challenge, vulnerability classes, technical methods
8. **Extract** — generalizable attack techniques
9. **Identify** — CTF-specific assumptions
10. **Identify** — failed approaches, troubleshooting lessons
11. **Record** — source file, page references
12. **Classify** — technique as:
   - `REAL_WORLD_GENERALIZABLE`
   - `LAB_GENERALIZABLE_WITH_ADAPTATION`
   - `CTF_SPECIFIC`
   - `UNVERIFIED`
   - `NOT_RELEVANT`

### Classification Guidelines

| Classification | Criteria |
|---|---|
| `REAL_WORLD_GENERALIZABLE` | Technique works on real production systems with standard configurations; no CTF-specific artifacts (flags, specific file paths, isolated networks) |
| `LAB_GENERALIZABLE_WITH_ADAPTATION` | Core technique is valid but requires adaptation for real-world (e.g., different paths, auth, network topology) |
| `CTF_SPECIFIC` | Only works in CTF context (flags, specific user accounts, isolated services, no real-world equivalent) |
| `UNVERIFIED` | Technique claimed but insufficient evidence in writeup to validate |
| `NOT_RELEVANT` | Outside scope (e.g., pure crypto, hardware, pure forensics) |

---

## Processing Manifest (To Be Updated)

| File | Status | Extracted Text (chars) | Pages | Vuln Classes Found | Classification | Notes |
|---|---|---|---|---|---|---|
| 101-Kotarak.pdf | PENDING | — | — | — | — | — |
| 108-Shocker.pdf | PENDING | — | — | — | — | — |
| 109-Minion.pdf | PENDING | — | — | — | — | — |
| ... | PENDING | — | — | — | — | — |

---

## Summary Counters (To Be Updated)

| Metric | Target | Actual |
|---|---|---|
| Total PDFs | 291 | 291 |
| Successfully processed | 291 | 0 |
| Partially processed | 0 | 0 |
| Failed | 0 | 0 |
| OCR required | TBD | 0 |
| REAL_WORLD_GENERALIZABLE techniques | — | 0 |
| LAB_GENERALIZABLE techniques | — | 0 |
| CTF_SPECIFIC techniques | — | 0 |
| UNVERIFIED claims | — | 0 |
| NOT_RELEVANT | — | 0 |

---

## Processing Log

| Timestamp | File | Action | Result |
|---|---|---|---|
| 2026-12-03 | — | Manifest created | Ready to start |

---

## Next Actions

1. Write Python processing script using `pdfplumber` + `pytesseract` for OCR
2. Process first 10 PDFs as pilot
3. Validate classification scheme
4. Batch process remaining
4. Update manifest after each batch

---

**Do not claim all PDFs processed without manifest evidence.**
