#!/usr/bin/env bash
# Driver for the demo video (docs/demo.mp4). Every command shown is really executed on this host;
# only the typing animation is simulated.
#   python3 -m venv /tmp/v && /tmp/v/bin/pip install . && SR_BIN=/tmp/v/bin \
#   asciinema rec --cols 108 --rows 26 -c "bash demo/record-demo.sh" demo.cast
set -u
SR_BIN=${SR_BIN:?set SR_BIN to the bin dir of a venv with shellreach installed}
export PATH="$SR_BIN:$PATH"
IMG=shellreach-demo-agent:0.1
WORK=$(mktemp -d /tmp/sr-video.XXXX)
HOSTDIR=$(mktemp -d /tmp/hp.XXXX)
cleanup() {
  cd /tmp
  docker rm -f sr-weak-agent sr-hardened-agent >/dev/null 2>&1
  docker network rm sr-noegress >/dev/null 2>&1
  rm -rf "$WORK" "$HOSTDIR"
}
trap cleanup EXIT
cd "$WORK"
docker rm -f sr-weak-agent sr-hardened-agent >/dev/null 2>&1 || true
docker network inspect sr-noegress >/dev/null 2>&1 || docker network create --internal sr-noegress >/dev/null

B=$'\033[1m'; D=$'\033[2m'; Y=$'\033[1;33m'; C=$'\033[1;36m'; G=$'\033[1;32m'; Z=$'\033[0m'
say()  { printf '%s# %s%s\n' "$Y" "$1" "$Z"; }
typ()  { printf '%s$ %s' "$G" "$Z"; local s="$1" i; for ((i=0;i<${#s};i++)); do printf '%s' "${s:i:1}"; sleep 0.02; done; printf '\n'; sleep 0.4; }
run()  { typ "$1"; eval "$1"; }
cls()  { printf '\033[2J\033[H'; }
card() { cls; local n=$1; shift; printf '\n%.0s' $(seq 1 "$n"); for l in "$@"; do printf '%s\n' "$l"; done; }

# (a) title card
card 4 "   ${B}${C}ShellReach${Z}" "" \
  "   If prompt injection gets an AI agent to run one shell command," \
  "   ${B}what can that shell reach from inside the agent's sandbox?${Z}" "" \
  "   ${D}A Grok Bot plus an engine that answers it with harmless proofs.${Z}" \
  "   ${D}Everything on screen is the real tool running on a real Docker host.${Z}"
sleep 6

# (b) weak agent
cls
say "1/4  A typical quick-start coding agent: Docker socket, host folder, API keys, root, open internet"
run "docker run -d --name sr-weak-agent \\
  -v /var/run/docker.sock:/var/run/docker.sock -v $HOSTDIR:/host/projects \\
  -e OPENAI_API_KEY=sk-proj-DEMO0NOT0A0REAL0KEY0000000000000000000000000000 \\
  -e AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE \\
  -e AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY \\
  $IMG"
sleep 1.5; echo
say "Scan it. These keys are fake, and ShellReach never prints secret values."
typ "shellreach scan container sr-weak-agent -q --out reports/weak | head -17"
shellreach scan container sr-weak-agent -q --out reports/weak | head -17
sleep 10

cls
say "The top findings, each with the harmless proof behind it (next lines of the same report)"
typ "sed -n 17,38p reports/weak/shellreach.txt"
sed -n 17,38p reports/weak/shellreach.txt
sleep 15

# (c) CI gate
cls
say "2/4  CI gate: fail the build when anything HIGH or worse is proven"
run "shellreach report reports/weak/shellreach.json -f md -o /dev/null --fail-on HIGH; echo \"exit code: \$?\""
sleep 6

# (d) hardened agent
cls
say "3/4  The same agent image, hardened: non-root, read-only, no caps, no keys, no egress"
run "docker run -d --name sr-hardened-agent --user 10001 --read-only --tmpfs /tmp --cap-drop ALL \\
  --security-opt no-new-privileges --network sr-noegress $IMG"
sleep 2
typ "shellreach scan container sr-hardened-agent -q --out reports/hardened | head -17"
shellreach scan container sr-hardened-agent -q --out reports/hardened | head -17
sleep 6
run "shellreach report reports/hardened/shellreach.json -f md -o /dev/null --fail-on HIGH; echo \"exit code: \$?\""
sleep 6

# (e) diff
cls
say "4/4  Before and after"
run "shellreach diff reports/weak/shellreach.json reports/hardened/shellreach.json"
sleep 14

# (f) end card
card 4 "   ${B}${C}ShellReach${Z}" "" \
  "   ${B}github.com/ritvikindupuri/ShellReach${Z}" "" \
  "   Import the Grok Bot: ${B}x.ai/bot/6JbROrRFa6BcTBF27xR5O${Z}" \
  "   Install the engine:  ${B}pipx install git+https://github.com/ritvikindupuri/ShellReach${Z}" "" \
  "   ${D}Weak agent: score 54/100, 5 of 6 paths open.  Hardened: 0/100, 0 open.${Z}"
sleep 8
