# 1. Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-11-28
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

Three people are building one system across three AWS accounts. Many of
our choices involve trade-offs that the code alone doesn't explain, for
example k3s vs EKS, FastAPI vs API Gateway, or GitHub Actions vs
CodePipeline.

Months from now, in a code review or a job interview, we will need to
explain *why* we chose something, not just *what* we built. Decisions
that only live in chat messages get lost.

## Decision

We record every significant architecture decision as a short
Architecture Decision Record (ADR) in `docs/adr/`:

- **One decision per file**, numbered in order: `NNNN-short-title.md`.
- **Sections:** Status, Context, Decision, Consequences.
- **"Significant" means** any of the following:
  - it is hard to reverse;
  - it costs money;
  - it affects more than one person's work;
  - someone will ask "why didn't you just use X?".
- **Accepted ADRs are not rewritten.** If we change our mind, we write a
  new ADR that supersedes the old one. The old one's status becomes
  "Superseded by ADR-NNNN".
- **ADRs go through a pull request like code**, so the whole team
  reviews them.

## Consequences

- Anyone can understand why the system is built the way it is, without
  asking us.
- Each ADR takes about 10–15 minutes to write.
- The trail of superseded ADRs shows how the design evolved, which is
  useful in interviews ("we started with X, measured Y, switched to Z").
