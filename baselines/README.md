# Baselines

This directory contains artifacts used for baseline comparisons in the LoadDRP evaluation.

## Files

- `baseline_comparison.csv`: supplementary comparison table reporting detection results for LoadDRP and baseline tools on the ground-truth vulnerability dataset.
- `codeql_custom/`: custom CodeQL queries used as the CodeQL-custom baseline.

The default CodeQL rules are not stored here because they are provided by the standard CodeQL distribution. The custom queries in this repository manually model selected sources, sinks, and additional flow steps for Load4Shell-style vulnerabilities.
