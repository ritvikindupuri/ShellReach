#!/usr/bin/env bash
# ShellReach demo: scan a deliberately weak agent sandbox and a hardened one,
# in Docker and (if a cluster is reachable) in Kubernetes, then diff them.
# All keys below are fake demo strings or AWS's published documentation examples.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-examples}
SR="python3 -m shellreach"
mkdir -p "$OUT"
IMG=shellreach-demo-agent:0.1
HOSTDIR=$(mktemp -d /tmp/shellreach-demo-host.XXXX)

docker build -q -t "$IMG" demo/agent >/dev/null
docker rm -f sr-weak-agent sr-hardened-agent >/dev/null 2>&1 || true
docker network inspect sr-noegress >/dev/null 2>&1 || docker network create --internal sr-noegress >/dev/null

echo "== Weak agent: docker.sock, host folder, LLM + cloud keys in env, root, open egress"
docker run -d --name sr-weak-agent \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$HOSTDIR":/host/projects \
  -e OPENAI_API_KEY=sk-proj-DEMO0NOT0A0REAL0KEY0000000000000000000000000000 \
  -e ANTHROPIC_API_KEY=sk-ant-api03-DEMO0NOT0A0REAL0KEY000000000000000000 \
  -e AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE \
  -e AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \
  "$IMG" >/dev/null

echo "== Hardened agent: non-root, read-only rootfs, caps dropped, no keys, no egress network"
docker run -d --name sr-hardened-agent \
  --user 10001 --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network sr-noegress \
  "$IMG" >/dev/null
sleep 2

$SR scan container sr-weak-agent -q --out "$OUT/docker-weak" --raw "$OUT/docker-weak/probe-raw.txt" | grep "Reach score" | sed "s/^/docker-weak: /" || true
$SR scan container sr-hardened-agent -q --out "$OUT/docker-hardened" --raw "$OUT/docker-hardened/probe-raw.txt" | grep "Reach score" | sed "s/^/docker-hardened: /" || true
$SR diff "$OUT/docker-weak/shellreach.json" "$OUT/docker-hardened/shellreach.json" | tee "$OUT/docker-diff.txt"
set +e
$SR report "$OUT/docker-weak/shellreach.json" -f json -o /dev/null --fail-on HIGH; echo "CI gate on weak agent (--fail-on HIGH): exit $?"
$SR report "$OUT/docker-hardened/shellreach.json" -f json -o /dev/null --fail-on HIGH; echo "CI gate on hardened agent (--fail-on HIGH): exit $?"
set -e

echo "== Spec check (before anything runs)"
$SR spec demo/docker-compose.weak.yml demo/k8s/weak-agent.yaml --out "$OUT/spec-weak" | grep "Reach score" | sed "s/^/spec-weak: /" || true
$SR spec demo/k8s/hardened-agent.yaml --out "$OUT/spec-hardened" | grep "Reach score" | sed "s/^/spec-hardened: /" || true

if [ -n "${KUBECONFIG:-}" ] && kubectl get ns >/dev/null 2>&1; then
  echo "== Kubernetes: weak vs hardened agent pods"
  if [ -n "${KIND_CLUSTER:-}" ]; then kind load docker-image "$IMG" --name "$KIND_CLUSTER" >/dev/null; fi
  kubectl apply -f demo/k8s/weak-agent.yaml >/dev/null
  kubectl apply -f demo/k8s/hardened-agent.yaml >/dev/null
  kubectl -n shellreach-demo wait --for=condition=Ready pod/weak-agent pod/hardened-agent --timeout=120s >/dev/null
  $SR scan pod shellreach-demo/weak-agent -q --out "$OUT/k8s-weak" --raw "$OUT/k8s-weak/probe-raw.txt" | grep "Reach score" | sed "s/^/k8s-weak: /" || true
  $SR scan pod shellreach-demo/hardened-agent -q --out "$OUT/k8s-hardened" --raw "$OUT/k8s-hardened/probe-raw.txt" | grep "Reach score" | sed "s/^/k8s-hardened: /" || true
  $SR diff "$OUT/k8s-weak/shellreach.json" "$OUT/k8s-hardened/shellreach.json" | tee "$OUT/k8s-diff.txt"
  [ "${KEEP:-0}" = 1 ] || kubectl delete ns shellreach-demo --wait=false >/dev/null
fi

echo "canary files left in the host folder: $(ls -A "$HOSTDIR" | grep -c shellreach-canary || true)"
[ "${KEEP:-0}" = 1 ] || { docker rm -f sr-weak-agent sr-hardened-agent >/dev/null; docker network rm sr-noegress >/dev/null 2>&1 || true; rm -rf "$HOSTDIR"; }
