# Safety: static analysis only

MalEvo analyzes potentially malicious PE files (`.exe`/`.dll`). The entire tool is built on
one premise: analysis is **static only** — files are parsed as bytes (via LIEF in
`malevo-prototype/backend/pe_features.py`, and via Ghidra headless / pyghidra in the LLMal
pipeline), never executed.

## ⚠ This repo now contains a live malware corpus (2026-07-17)

`LLMal/LLMal_package/data_malware/raw/{binaries,zips}/` holds **~7,000 live PE malware
samples** (MalwareBazaar + MalwareDrift research corpora) delivered as part of the LLMal
model handoff (`LLMal/LLMal_package/README_HANDOFF.md` — read its warning section). Rules:

- `LLMal/` is blocked by the root `.gitignore` and must **never** be committed or pushed
  (the remote is a public GitHub repo). Never run `git add -f LLMal` or weaken that
  ignore rule.
- Samples are processed **statically only** (Ghidra/LIEF parse bytes). Never execute,
  never open with a default handler, never copy samples out of the corpus tree.
- End-to-end testing of the analysis pipeline against real samples is the team's manual
  decision, per the pre-existing rule below — agents verify with benign PE files and the
  pre-encoded `.pt` tensors in `data_malware/LLMal/encoded/` (non-executable data) instead.

- Never execute, run, or double-click a file being analyzed or used as a test fixture for this
  project. No `os.system`/`subprocess` calls that run a PE sample, no opening `.exe`/`.dll`
  test files with the OS's default handler, no "let's just run it to confirm the detector is
  right" shortcuts.
- Treat any file supplied for testing/debugging as if it may be real malware, regardless of
  its apparent source or name.
- If asked to test with real malware samples, that must happen only inside an isolated VM
  outside the agent's own execution environment — never inline as part of a coding task. This
  mirrors the existing warning in `malevo-prototype/README.md`'s "Phạm vi prototype" (⚠ An
  toàn) section, elevated here so it's always loaded rather than only read on demand.
