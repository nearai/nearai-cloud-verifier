# NEAR AI Cloud verification

**⚠️ Inconclusive** · Models **16** · Reports verified **27/29** · Failed checks **0** · Inconclusive checks **2**

Observed at 2026-12-27T19:20:38Z · Stale after 2026-12-27T21:20:38Z

## Verification results

| Target | CPU TEE | GPU | TLS binding | Reports | Status |
| --- | --- | --- | --- | ---: | --- |
| Gateway | TDX | — | ✅ Bound | 1/1 | ✅ Pass |
| Qwen/Qwen3-Embedding-0.6B | TDX | NRAS | — | 1/1 | ✅ Pass |
| Qwen/Qwen3-Reranker-0.6B | TDX | NRAS | — | 1/1 | ✅ Pass |
| Qwen/Qwen3-VL-30B-A3B-Instruct | TDX | NRAS | — | 1/1 | ✅ Pass |
| Qwen/Qwen3.6-35B-A3B-FP8 | TDX | NRAS | — | 1/1 | ✅ Pass |
| Qwen/Qwen3.8-27B | TDX | NRAS | — | 2/2 | ✅ Pass |
| Qwen/Qwen3.8-27B-abliterated | TDX | NRAS | — | 2/2 | ✅ Pass |
| black-forest-labs/FLUX.2-klein-4B | TDX | NRAS | — | 1/1 | ✅ Pass |
| deepseek-ai/DeepSeek-V4.1-Flash-1017 | TDX | NRAS | — | 2/2 | ✅ Pass |
| deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated | TDX | NRAS | — | 2/2 | ✅ Pass |
| deepseek-ai/DeepSeek-V4.1-Flash-1214 | SEV-SNP ×1 | NRAS ×1 | — | 1/2 | ⚠️ Inconclusive |
| deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated | SEV-SNP ×1 | NRAS ×1 | — | 1/2 | ⚠️ Inconclusive |
| moonshotai/kimi-k3.1-pro | SEV-SNP | NRAS | — | 2/2 | ✅ Pass |
| moonshotai/kimi-k3.1-pro-abliterated | SEV-SNP | NRAS | — | 2/2 | ✅ Pass |
| openai/privacy-filter | TDX | NRAS | — | 1/1 | ✅ Pass |
| openai/whisper-large-v3 | TDX | NRAS | — | 1/1 | ✅ Pass |
| z-ai/glm-5.3-flash | TDX | NRAS | — | 5/5 | ✅ Pass |

## Checks needing attention

- **deepseek-ai/DeepSeek-V4.1-Flash-1214** — Required data unavailable
- **deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated** — Required data unavailable

## Coverage

Verified model reports · TDX **20** · SEV-SNP **6** · GPU **26**

Report counts show verified / returned. Hardware labels cover verified reports only.
A dash means the check does not apply.

Golden Measurements · Not checked

Verifier `b78bc311dbfe8e9dcdd959b9bc9d5df1b3a67d9f` · SDK 0.5.0 · Policy 1

[Archived JSON](2026/12/27/52158806212-1/report.json)
