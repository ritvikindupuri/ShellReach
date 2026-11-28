# Routine: re-check on a new agent image or pod spec

**Trigger:** a new tag or digest in the watched image repository, or a commit that changes a Dockerfile,
compose file or Kubernetes manifest in the watched Git repo. If an event trigger is not available, poll
hourly and compare the latest image digest or commit SHA with the one saved in memory.

**Prompt:**

A new agent image or pod spec appeared in the source I told you to watch. Using the agent-sandbox-audit skill:
1. Identify what changed: the new image reference (with digest) or the changed spec files. Save the new digest or commit SHA so it is not processed twice.
2. For changed compose files or Kubernetes manifests, run `shellreach spec <files> -f json -o ~/shellreach-runs/<target-slug>/spec-<sha>.json`.
3. For a new image, run `shellreach scan image <image@digest>` with the same `--run-arg` flags the agent uses in production (saved at setup), output to `~/shellreach-runs/<target-slug>/image-<digest12>/`.
4. Diff each result against that target's `baseline.json`.
5. Message me only if something is new or worse at or above my alert threshold: what changed (image or commit), the new chains in plain English, and the fix snippets. If the change made things better, send one short line saying which paths closed.
Never deploy, push, change a cluster, or edit the repo. Never print secret values.
