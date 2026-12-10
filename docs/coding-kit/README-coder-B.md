# CredCheck: Second-Coder Guide

Thank you for helping. You will label how artificial intelligence (AI) was involved in
discovering a set of publicly disclosed software vulnerabilities (CVEs), using a written
codebook. Your labels are compared with another coder's to measure whether the codebook
can be applied consistently by different people. There are no "right" answers you are
expected to find; apply the codebook as written.

## Time and deadlines
| Step | Records | Time | Due |
|---|---|---|---|
| 1. Read CODEBOOK.md twice and CODING-PROTOCOL.md once | - | 60 min | before the calibration call |
| 2. Calibration coding (alone) | 15 | ~1 h | agreed date |
| 3. Calibration call with the primary coder | - | ~1 h | agreed date |
| 4. Reliability coding (alone) | 100 | 5-6 h, any number of sittings | agreed date |
| 5. Send back two files | - | 2 min | same day |

## 1. Setup (once)
Install uv:
- macOS / Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh`, then open a new terminal.
- Windows (PowerShell): `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`

Unzip the kit, open a terminal **inside the unzipped folder**, then:

macOS / Linux:
    uv venv .venv --python 3.12
    uv pip install --python .venv wheel/*.whl
    .venv/bin/credcheck --help

Windows:
    uv venv .venv --python 3.12
    uv pip install --python .venv (Get-ChildItem wheel\*.whl)
    .venv\Scripts\credcheck --help

Below, `credcheck` means `.venv/bin/credcheck` (macOS/Linux) or `.venv\Scripts\credcheck`
(Windows). Always run commands from inside the kit folder.

## 2. How coding works
    credcheck coding code --coder B --set calibration

For each record the tool shows an EVIDENCE PACKET (CVE record, OSV data, secondary sources),
then asks the codebook questions. Open the links when the packet does not settle a question,
in the order S1 -> S5 (see CODING-PROTOCOL.md). About 4 minutes per record; at 8 minutes,
choose your best answer and explain in the notes field.
- Answers must be one of the choices shown in [brackets]; anything else is rejected.
- Some questions are skipped automatically.
- F13: paste every page you relied on, separated by spaces.
- F14: one or two sentences; start with `CB:` if a codebook rule felt unclear.

Pausing: Ctrl-C at any prompt. The current record is NOT saved; earlier ones are. Run the
same command again to resume. Fixing a mistake:
    credcheck coding code --coder B --set calibration --redo CVE-2026-12345

## 3. Field cheat-sheet (the codebook is authoritative)
F1  Is AI linked to FINDING the bug? (not as the affected product, not only in the fix)
F2  Strongest level any source CLAIMS: generated / augmented / assisted / unspecified.
F3  Where that claim appears.
F4  What the CVE record, advisory or fix commit (S1-S3) SUPPORT.
F5  Evidence level of that support (E5 record credits ... E0 unresolvable/contradicted).
F6  Is that supporting source independent of the AI vendor/finder?
F7  Did any source say humans validated the finding? ("triaged by" = partial)
F8  Is a person named as finder/reporter in the record or advisory?
F9  Was AI involved in writing the FIX?
F10 Was the fix written by the finder's organisation?
F11 Flags (comma-separated, from the list shown).
F10b Did the maintainer's fix implement the fix proposed in the report?
F12 Organisations / systems / models involved in DISCOVERY (vocabulary names).
F12b Organisations / systems / models involved in the FIX (blank if none).

## 4. Rules
1. Code ALONE. Do not discuss specific records until you have sent back your reliability
   file. The calibration call is the only exception.
2. Do not use AI assistants to decide labels. Reading the linked web pages is expected.
3. Code records in the order the tool presents them.
4. Do not edit the .jsonl files by hand; use --redo.
5. If a link is dead or restricted, code from what is available and say so in F14.

## 5. Calibration call
Bring your labels; we compare field by field and fix unclear rules before reliability coding.
Calibration labels are never analysed.

## 6. Reliability coding
    credcheck coding code --coder B --set reliability

## 7. Sending back
    labels/coder_B/calibration.jsonl
    labels/coder_B/reliability.jsonl
Keep the kit folder until receipt is confirmed.

## Credit
Acknowledged by name in the paper and dataset, or co-author if you also join adjudication.
