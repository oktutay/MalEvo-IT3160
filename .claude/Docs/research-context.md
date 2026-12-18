# Research & competition context

Condensed from the papers (`docs/papers/LLMal-1.pdf`, `docs/papers/LLMal_ICDM2026.pdf`),
the project proposal (`docs/papers/SCIC 2026 - MalEvo proposal.docx`), and the mentor
meeting report (`docs/reports/Report họp 14_7_2026.docx`), so this doesn't need to be
re-parsed from binary files each
session. **This is a human-maintained summary, not auto-synced — if the source documents
change, update this file manually; the original documents remain the source of truth.**

## Team & competition

- Team **BDB_Security**, competing in **SCIC 2026**.
- Nguyễn Gia Bách — lead author of the LLMal paper, technical lead (core AI model: execution
  graphs, GNN, drift-robustness, explainability).
- Đào Anh Tú (team lead) — product direction, business model, team coordination, system
  build-out.
- Vũ Văn An — backend/infra development and operations.
- Nguyễn Lê Nam — frontend/dashboard development, integration, QA.

## What the full (paper) system is designed to do

MalEvo's pitch is graph-deep-learning-based malware detection specialized for **zero-day
variant detection with transparent natural-language explanations** — positioned against
signature-based AV, which structurally lags new variants. Headline published numbers:
**F1 97.87%** on MalwareBazaar; only an **11.62 pp** F1 drop on post-drift (new) malware,
vs. an industry-survey average drop of **32.23 pp** (Ma et al., 2021) and beating the
strongest baseline (IMCFN) by **19.90 pp**. These are the numbers currently hardcoded in
`malevo-prototype/backend/demo_data.py: TIME_TRAVEL`.

Full pipeline (not implemented in the prototype — see `.claude/Docs/architecture.md` for
what *is* implemented):
1. **CEG (Canonical Executable Graph)** — disassemble the PE file (Ghidra, or IDA Pro per the
   2026-07-14 mentor meeting) into basic blocks, build a directed graph with 4 edge types
   (sequential, conditional branch, intra-function call, inter-procedural call/communication).
2. **PalmTree** — embeds each assembly instruction into a context vector, aggregated per
   basic block.
3. **Edge-aware GAT** — graph attention network that propagates features over the CEG,
   distinguishing edge types.
4. **HSIC-based multi-component decorrelation + variance preservation** — instead of pooling
   the graph into one global vector (prone to drift), project into multiple statistically
   independent components. This is the core drift-robustness mechanism.
5. **Integrated Gradients + LLM** — trace the prediction back to the most influential graph
   nodes/API calls, then have a constrained LLM turn that evidence into a natural-language
   explanation.

Planned full-system stack per the proposal: PyTorch + PyTorch Geometric for the model,
FastAPI backend, **React + D3.js/vis.js** for the dashboard. Note: the actual prototype
frontend uses plain HTML/CSS/vanilla JS + Chart.js instead of React — a deliberate
scope-reduction for the demo, consistent with `malevo-prototype/README.md`'s own "Phạm vi
prototype" disclaimer.

## MVP plan (from the proposal)

Build a static-analysis pipeline (Ghidra/LIEF) over a MalwareBazaar subset split by time to
simulate drift, train a reduced family classifier with the decorrelation mechanism, measure
old-vs-new-malware accuracy (the "time travel" experiment), and build the dashboard with the
evolution tree and traditional-AV comparison. Budget estimate ~150-200M VND (50% software dev,
30% infra/compute, 20% data/marketing/partnerships). Target users: SOC/CERT teams, banks and
enterprises, security-cleared government agencies, cybersecurity education.

## Scope decisions (2026-07-16, supersede older ambitions where they conflict)

The team froze v1 scope for the SCIC 2026 build (recorded in
`docs/Plan MalEvo - tong hop 17_7_2026.md` §1 — merged from the original 16/7 plan):

- **Static analysis only** — no dynamic analysis/sandboxing in v1 (hardware cost + security
  risk); it goes on the "future development" roadmap only.
- **PE files / Windows only** — no Linux/ELF or Android yet.
- **Phylogeny/evolution tree dropped** from the product (low practical value for
  enterprises/non-experts). Its early-warning value is kept as a per-file zero-day flag +
  drift score instead. Replaced by a **malware knowledge library** (`knowledge/` — markdown
  entries for families/APIs/ATT&CK techniques) serving triple duty: RAG source for the
  constrained-LLM explanations, public reference pages, and a future community-contribution
  surface.
- **Not paper-bound**: the team explicitly welcomes external tools beyond the LLMal paper —
  planned adoptions include capa (Mandiant) for capability detection + MITRE ATT&CK mapping,
  YARA for a fast triage tier, and ONNX/CPU quantization for GPU-free deployment.
- The team **has the trained model + weights + test results** from the paper; data will be
  added later. Integration plan: an `AnalysisEngine` interface so the real GNN engine plugs
  in behind the existing JSON contract with the heuristic engine kept as fallback.
- Process: Scrum-lite with 1-week sprints aligned to Monday-evening mentor meetings, plus
  Secure-SDLC-lite practices (PR reviews, bandit/pip-audit in CI, upload input hardening).

## Model integration facts (2026-07-17, resolves earlier open questions)

Confirmed by the team — supersedes the "CEG disassembly tool" ambiguity in the architecture
section above and the open questions from the 2026-07-16 session:

- **Weights are already trained** (from the paper's model) — no training needed to start
  integration. If retraining is ever needed, the team estimates only ~2 hours.
- **Feature extraction / CEG-building pipeline is already handled inside the model package**
  — not a separate Ghidra/IDA decision to make; the model bundle owns this step end-to-end.
- **The explanation LLM is already integrated inside the model** — not a separate
  provider choice (commercial API vs. local) to make at the backend-integration stage.
- **Zero-day / drift signal is a continuous OOD/distribution-distance score**, not just a
  boolean — surface it as a gauge on the analysis result UI, not a flat "yes/no" flag.
- **Deployment target for now: local self-hosted** (dev machine / lab machine at demo time).
  Cloud deployment is deferred — no domain name yet.
- Practical implication: the `GNNEngine` integration work (see `AnalysisEngine` interface
  above) is narrower than originally scoped — mainly a wrapper around the existing model
  package's `analyze()`-equivalent call, plus a CPU inference-speed benchmark and wiring the
  OOD score into the response JSON's `zero_day`/confidence fields. Full detail:
  `docs/Plan MalEvo - tong hop 17_7_2026.md`, §1 (bảng "4 câu hỏi chặn Sprint 0").

## Package reality check (2026-07-17 pm, after inspecting the delivered LLMal package)

The handoff package (`LLMal/LLMal_package/`) landed on the lab machine and was fully
inspected + integrated the same day. It confirms most of the facts above, with **two
corrections** (raise these with Bách before the 20/7 mentor meeting):

- ✅ Feature extraction/CEG **is** fully inside the package (Ghidra 12.0.4 bundled,
  `auto_disasm.py` → `build_ceg.py` → `encode_graphs.py` all reusable per-file) — confirmed;
  the prototype's `GNNEngine` imports them directly.
- ✅ Weights trained — JE02 checkpoints present and verified (48/48 family predictions on
  pre-encoded tensors; e2e benign-PE run ~7-10s/file on the lab RTX 3060).
- ❌ **"Explanation LLM is already integrated inside the model" — not in the package.**
  `LLMal_package/LLMal/CLAUDE.md` explicitly lists the Stage-3 text/LLM loop under "What
  does NOT yet exist"; the XAI that exists is Integrated-Gradients attribution +
  faithfulness eval (no NL generation). MalGPT (separate subproject) is excluded from the
  handoff. → v1 uses a Vietnamese template explanation in `GNNEngine._explain`; the
  constrained-LLM + RAG knowledge-library step stays on the roadmap (SDLC plan §3).
- ❌ **"Model outputs a continuous OOD/distribution-distance score" — no such output in the
  package.** `LLMalModel.forward` returns `logits`/`Z`/`H_list` only; no OOD head or
  distance computation exists anywhere in `src/LLMal/`.

**Update (2026-07-17 pm) — both gaps now addressed in the prototype (proxies → real):**
- **OOD/novelty is now real** (`backend/engine/ood.py`): Mahalanobis distance in the
  component space **Z** (the exact "distance in component space Z against training-set
  statistics" idea) — fit once by `scripts/fit_ood_stats.py` into
  `engine/artifacts/ood_stats_bazaar.npz`. Validated: leave-one-family-out AUROC≈0.92;
  bazaar-vs-drift AUROC≈**0.93** khi drift được **re-encode đúng aed_bazaar** (đường
  production). Đính chính 17/7 tối: số **1.00** công bố ban đầu là artifact lệch encoder —
  `encoded/drift/*.pt` của gói được encode bằng `aed_drift.pt` (xem
  `configs/LLMal/encode_drift.yaml`) nên khoảng cách bị thổi phồng ~60×. Đây vẫn là tín
  hiệu novelty thật (không phải proxy softmax), nhưng: tại ngưỡng novelty 0.6 chỉ bắt ~35%
  họ mới, và benign KHÔNG tách khỏi drift trong Z (probe 17/7 — xem
  `docs/reports/Report probe benign open-set 17_7_2026.md`). Still worth confirming with Bách
  whether the paper intends a specific alternative formula.
- **Explanation is now IG-grounded** (`backend/engine/explain_ig.py`): uses the package's
  own `compute_ig` + `select_nodes` to pick the most influential CEG blocks → structured
  evidence → Vietnamese report. This is the paper's evidence-selection half; the frozen-LLM
  text-generation half is a seam (`MALEVO_EXPLAIN_LLM=1` + API key), default = grounded
  template. The LLM report code is still not in the package and must be built when wanted.
- Single-file pipeline proven **bit-identical** to the official batch CLI
  (`scripts/prove_pipeline_equivalence.py`).

Integration facts learned from the package itself (authoritative, from
`README_HANDOFF.md` + `LLMal_package/LLMal/CLAUDE.md`):
- Env: Python 3.12 + uv; torch 2.11.0+cu126, PyG 2.7.0, torch-scatter pinned wheel,
  pyghidra ≥3 (needs a **full JDK ≥21** — javac required; a JRE is not enough).
- Serving checkpoint: `src/LLMal/Training/checkpoints/llmal/bazaar_20260512_152656/best.pt`
  (self-contained: `model_state` + `cfg` + `in_channels` + `n_classes`); 6 families =
  Gozi, GuLoader, Heodo, IcedID, njrat, Trickbot. Drift checkpoints (7 families,
  pre 79.50 → post 67.35 F1) power the time-travel numbers later.
- Data root is path-configurable (`LLMAL_DATA_ROOT`), but single-file inference needs no
  dataset paths at all.
- ⚠ The package contains ~7,000 live malware binaries — `LLMal/` is gitignored; see
  `.claude/rules/safety.md`.

- Consider using **IDA Pro** (disassembler + decompiler + debugger, Graph View) for the static
  analysis / graph-building step, as an alternative or addition to Ghidra/LIEF.
- Strengthen the method's persuasiveness by testing on more malware types: obfuscated,
  encoded, memory-resident, and non-Windows (Linux) malware.
- Possible enhancements raised: dynamic analysis (execute in an isolated sandbox and observe
  real behavior) as a complementary signal; multi-threaded processing so the system can
  analyze multiple files in parallel; a module mapping detected malware to **MITRE ATT&CK**
  in the output to further increase explainability.
- Next meeting: expected evening of Monday, 2026-07-20.
