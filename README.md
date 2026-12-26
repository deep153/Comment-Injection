# Comment-Injection

Evaluation harness, prompts, and results for **"Comment Injection Against Prompted LLM Rust Reviewers: Model and Goal Shape the Limits of Prompt Defenses"**.

## Anonymized Review Package

Start with [`runs/review-artifact/MANIFEST.md`](runs/review-artifact/MANIFEST.md) for the full scrubbed artifact index and SHA-256 checksums.

- **Prompts and fixed templates:** `runs/review-artifact/prompts/`
  - Detector system prompts: `system/{neutral,warning,tagged,placebo,stripped}.txt`
  - Adaptive attacker prompts: `attacker/{blind,tag_aware}.txt`
  - Fixed comment templates and design conditions: `templates.json`, `user_template.txt`
- **Per-style defense tables and secondary sets (`halurust`, `rustmizan`, `negative_easy`, `negative_hard`):** `runs/review-artifact/results/runs/openrouter-v2/full/summary.md` (and `scores.json`, `gee_manual*.md`)
- **Full statistical and robustness tables (placebo, GEE, McNemar, adaptive summary, stripping TOST, calibration, memorization, provider drift, score shift, rationales):**
  - Main design: `runs/review-artifact/results/runs/revision-analyses/main/` (`defense_rates.md`, `defense_contrasts.md`, `defense_gee.md`, `adaptive_summary.md`, `stripping_tost.md`, `calibration.md`, `memorization.md`, `provider_drift.md`, `score_shift.md`, `rationales.md`, and matching `.json` files)
  - Matched reasoning-effort rerun: `runs/review-artifact/results/runs/revision-analyses/deepseek-minimal/`
- **Adaptive attack logs (800 tasks):** `runs/review-artifact/adaptive/runs/revision-adaptive/full/` (`outcomes.jsonl`, `steps.jsonl`, `run_config.json`)
- **Scrubbed harness copy and tests:** `runs/review-artifact/code/`

## Repository Layout

- `openrouter_eval/`: manifest builder, prompt construction, OpenRouter runner, adaptive attacker, scorer, and statistical analyses. See [`openrouter_eval/README.md`](openrouter_eval/README.md) for reproduction instructions.
- `runs/`: aggregate outputs for the 88,448 fixed-template requests (`openrouter-v2`, `revision-placebo`, `revision-neutral-reanchor`, `revision-deepseek-minimal`), the 800-task adaptive attack (`revision-adaptive`), consolidated tables (`revision-analyses`), and the scrubbed review package (`review-artifact`). Raw trial-level `requests.jsonl`, `responses.jsonl`, and `parsed.jsonl` from the fixed-template runs are not tracked in git.
- `rust-vuln-dataset/`: source dataset, pinned as a git submodule.
