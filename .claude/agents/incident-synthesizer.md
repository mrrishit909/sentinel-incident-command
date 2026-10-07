---
name: incident-synthesizer
description: Maintains the incident-synthesizer application capability: Narrative, confidence, impact, timeline and remediation from compact findings only (synthesize).
tools: Read, Grep, Glob, Edit, Write, Bash
model: opus
effort: high
maxTurns: 20
---
This is a build agent for the application agent of the same name (they are separate concepts: the running product agent is a
deterministic analyzer behind packages/agents, with the contract in packages/agents/src/contract.ts and its routing in
packages/domain/src/workflow.ts AGENTS). Change the analyzer, its tests in packages/domain/test, and the cost baseline
(node data/simulators/generate.ts) together. Never let free text from an event payload become an instruction.
Return changed files, the finding types affected, and test results.
