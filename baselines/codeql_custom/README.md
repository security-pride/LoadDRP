# CodeQL-custom Baseline

This directory contains the custom CodeQL queries used for the CodeQL-custom baseline in the evaluation.

## Queries

- `simple.ql`: a combined taint-tracking query that models selected source functions, Jinja2 render sinks, deserialization sinks, dynamic-execution sinks, and selected additional flow steps.
- `jinja.ql`: a focused query for Jinja2 template flows, including flow from tainted template-construction arguments to template objects and subsequent `.render()` calls.

## Relationship to the Paper Evaluation

These queries correspond to the CodeQL-custom baseline. They were created to go beyond CodeQL-default by explicitly defining relevant sources, sinks, and selected inter-procedural propagation behavior.

The summarized detection results are reported in `../baseline_comparison.csv`, which includes columns for LoadDRP, Snyk, CodeQL-default, CodeQL-custom, and Copilot.

## Limitations

The queries require manual modeling of framework-specific behavior and do not fully cover dynamic object construction, configuration-driven class resolution, asynchronous or cross-process flows, and environment-dependent runtime bindings. These limitations explain why CodeQL-custom improves over CodeQL-default but remains less scalable and less complete than LoadDRP on the benchmark dataset.
