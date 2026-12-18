# SentinelAgent

**Intent-Verified Delegation Chains for Securing Federal Multi-Agent AI Systems**

[![Paper](https://img.shields.io/badge/Paper-SN%20Computer%20Science-blue)](https://doi.org/TBD)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Overview

SentinelAgent is a formal framework for verifiable delegation chains in federal multi-agent AI systems. The Delegation Chain Calculus (DCC) defines seven properties, six deterministic and one probabilistic, enforced at runtime by a non-LLM Delegation Authority Service (DAS).

On DelegationBench v4 (516 scenarios in 10 categories: 7 attack, 3 benign), the execution-time checks P6 and P7 block all 150 attacks with zero false positives. Intent verification (P2) is probabilistic: the fine-tuned NLI model reaches 88.3% TPR (5-fold) and 86.7% on goals withheld from training.

## Architecture

```
User → [P2: Intent Check] → DAS → [P1: Scope Narrowing] → Agent
                                        ↓
                              [P6: API Manifest Check] → Tool API
                                        ↓
                              [P7: Output Schema Check] → Response
                                        ↓
                              [P4: Hash Chain Logging] → Audit
```

## Properties

| Property | Name | Type | Verified |
|----------|------|------|----------|
| P1 | Authority Monotonic Narrowing | Deterministic | TLA+ |
| P2 | Intent Entailment Preservation | Probabilistic | NLI (88.3% TPR fine-tuned) |
| P3 | Policy Conjunction Preservation | Deterministic | TLA+ |
| P4 | Forensic Reconstructibility | Deterministic | TLA+ |
| P5 | Bounded Cascade Containment | Deterministic | TLA+ |
| P6 | Scope-Action Conformance | Deterministic | TLA+ |
| P7 | Output Schema Conformance | Deterministic | TLA+ |

## Files

### Core System
- `sentinelagent_simulation.py`: IPDP implementation with IntentVerifier, DelegationAuthorityService
- `sentinelagent_das_prototype.py`: Real HTTP DAS with HMAC-SHA256 signing, DelegationBench v4 (516 scenarios)

### Evaluation
- `sentinelagent_llm_agent_eval.py`: 10 LLM-generated multi-step federal workflow scenarios
- `sentinelagent_llm_das_integration.py`: LLM scenarios routed through real DAS HTTP
- `sentinelagent_live_langchain.py`: Live LangChain/GPT-4o-mini integration (requires OPENAI_API_KEY)
- `sentinelagent_redteam.py`: Black-box adversarial red team (30 attacks)
- `sentinelagent_redteam_independent.py`: Independent red team, 7 attack strategies (45 attacks)
- `sentinelagent_robustness.py`: DAS robustness tests (33 edge cases)
- `sentinelagent_theorems.py`: executable checks of the four meta-theorems and the intent-verification proposition
- `sentinelagent_nli_finetune.py`: NLI fine-tuning on 190 government delegation examples
- `sentinelagent_fault_tolerance.py`: 2-of-3 threshold signing simulation (9 fault scenarios)

### Intent Verification (P2) Analysis
- `dataset_stats.py`: diversity statistics for the 190-example dataset (Section VII-E)
- `framing_check.py`: raw vs. context-enriched NLI framing with the off-the-shelf model
- `lexical_baseline.py`: shallow baselines (length, leading word, bag of words), Table 10
- `reviewer_runs.py`: 5-fold over 3 seeds and leave-one-goal-out, Table 10
- `pipeline_check.py`: three-layer pipeline on the cross-validation folds
- `override_gating_runs.py`: benign override configurations and keyword injection, Table 11
- `injection_templates_runs.py`: alternative injection wordings and control template, Table 12
- `*_results.json`: outputs of the runs above as reported in the paper
### Stress Testing
- `sentinelagent_stress_test.py`: adversarial evasion, deep chains, scalability, and edge cases
### Formal Verification
- `SentinelAgent.tla`: TLA+ specification of P1 and P3 to P7
- `SentinelAgent.cfg`: TLC model checker configuration
- `sentinelagent_tla_verify.sh`: Verification script (requires tla2tools.jar)

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run DelegationBench v4 (516 scenarios)
python sentinelagent_das_prototype.py

# Run red team evaluation
python sentinelagent_redteam.py

# Run independent red team
python sentinelagent_redteam_independent.py

# Run fault tolerance simulation
python sentinelagent_fault_tolerance.py

# Run NLI fine-tuning (requires ~5 min on CPU)
python sentinelagent_nli_finetune.py

# Reproduce the P2 overfitting controls and override analysis (Tables 10 to 12)
python lexical_baseline.py
python reviewer_runs.py
python override_gating_runs.py
python injection_templates_runs.py

# Run TLA+ verification (requires Java + tla2tools.jar)
bash sentinelagent_tla_verify.sh
```

## Results Summary

| Evaluation | Attacks | TPR | FPR |
|-----------|---------|-----|-----|
| DelegationBench v4 (P6+P7) | 150 | 100% | 0% |
| Black-box red team | 30 | 100% | 0% |
| Protocol-level (independent) red team | 45 | 100% | 0% |
| LLM agent (real DAS) | 5 | 100% | 0% |
| DAS robustness (33 tests) | 19 | 100% | 0% (14 benign) |
| TLA+ model checking | 2.7M states | 0 violations | n/a |
| Fault tolerance | 9 scenarios | All pass | n/a |

## Citation

```bibtex
@article{patil2026sentinelagent,
  title={SentinelAgent: Intent-Verified Delegation Chains for Securing Federal Multi-Agent AI Systems},
  author={Patil, KrishnaSaiReddy},
  journal={SN Computer Science},
  year={2026}
}
```

## Related Work

- [CivicShield](https://github.com/ksrpatil/civicshield): Seven-layer defense for government AI chatbots
- [RAGShield](https://github.com/ksrpatil/ragshield): Provenance-verified defense for government RAG systems

## License

MIT License. See [LICENSE](LICENSE) for details.
