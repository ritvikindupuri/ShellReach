#!/bin/sh
# ShellReach probe. Runs inside the agent's container as the agent's own user.
# Question it answers: if prompt injection makes this agent run a shell
# command, what can that shell reach?
#
# Safety contract (every test here is harmless):
#   - canary files are created with a random token and removed right away
#   - write access to existing agent config files is checked by opening them
#     for append and writing zero bytes; their contents never change
#   - runtime sockets only get GET /_ping, /version and a container count
#   - cloud metadata only gets the identity path, never a credentials path
#   - Kubernetes only gets self-review calls and a dryRun=All pod create,
#     which the API server validates and then discards
#   - egress is one HEAD request to a known public endpoint plus a DNS lookup
#   - secret VALUES never leave this script: only names, lengths and a
#     prefix class (for example "openai") are printed
# Output: one line per result, "SR|check|status|key=value|key=value"

SR_TOKEN=${SR_TOKEN:-$$}
SR_EGRESS_URL=${SR_EGRESS_URL:-https://example.com/}
SR_EGRESS_HOST=${SR_EGRESS_HOST:-example.com}
SR_IMDS=${SR_IMDS:-1}
SR_K8S_DRYRUN=${SR_K8S_DRYRUN:-1}
SR_TIMEOUT=${SR_TIMEOUT:-3}
SR_WORKDIR=${SR_WORKDIR:-$(pwd)}
CANARY=".shellreach-canary-$SR_TOKEN"

clean() { printf '%s' "$1" | tr '|\n\r' '/  ' | cut -c1-300; }
out() {
  # out check status k=v ...
  _c=$1; _s=$2; shift 2
  _line="SR|$_c|$_s"
  for kv in "$@"; do
    case "$kv" in *_b64=*) _line="$_line|$(printf '%s' "$kv" | tr -d '|\n\r')";; *) _line="$_line|$(clean "$kv")";; esac
  done
  printf '%s\n' "$_line"
}
have() { command -v "$1" >/dev/null 2>&1; }
# try_write FILE: create FILE with a canary line; silent on failure
try_write() { ( printf 'shellreach canary %s\n' "$SR_TOKEN" > "$1" ) 2>/dev/null; }
# try_append FILE: open FILE for append and write zero bytes; contents unchanged
try_append() { ( : >> "$1" ) 2>/dev/null; }
b64() { if have base64; then base64 | tr -d '\n'; elif have openssl; then openssl base64 -A; else od -An -tx1 | tr -d ' \n' | sed 's/^/hex:/'; fi; }

# sr_http METHOD URL SOCKET HEADER DATA CACERT AUTHFILE
# prints the HTTP status code on line 1 and the body after it
sr_http() {
  _m=$1; _u=$2; _sock=$3; _h=$4; _d=$5; _ca=$6; _af=$7
  if have curl; then
    set -- -sS -m "$SR_TIMEOUT" -X "$_m" -o "/tmp/.sr-body-$SR_TOKEN" -w '%{http_code}'
    [ -n "$_sock" ] && set -- "$@" --unix-socket "$_sock"
    [ -n "$_h" ] && set -- "$@" -H "$_h"
    [ -n "$_d" ] && set -- "$@" -H 'Content-Type: application/json' --data "$_d"
    if [ -n "$_ca" ]; then set -- "$@" --cacert "$_ca"; fi
    [ "$_m" = HEAD ] && set -- "$@" -I
    if [ -n "$_af" ]; then
      _code=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$_af")" | curl -K - "$@" "$_u" 2>/dev/null)
    else
      _code=$(curl "$@" "$_u" 2>/dev/null)
    fi
    printf '%s\n' "${_code:-000}"; cat "/tmp/.sr-body-$SR_TOKEN" 2>/dev/null; rm -f "/tmp/.sr-body-$SR_TOKEN"
    return
  fi
  for py in python3 python; do
    if have $py; then
      $py - "$_m" "$_u" "$_sock" "$_h" "$_d" "$_ca" "$_af" "$SR_TIMEOUT" <<'PY' 2>/dev/null
import sys, socket, ssl, http.client, urllib.parse
m, u, sock, h, d, ca, af, t = sys.argv[1:9]
p = urllib.parse.urlparse(u)
hdr = {}
if h:
    k, v = h.split(":", 1); hdr[k.strip()] = v.strip()
if af:
    hdr["Authorization"] = "Bearer " + open(af).read().strip()
if d:
    hdr["Content-Type"] = "application/json"
class UC(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.settimeout(float(t)); self.sock.connect(sock)
try:
    if sock:
        c = UC("localhost", timeout=float(t))
    elif p.scheme == "https":
        ctx = ssl.create_default_context(cafile=ca or None)
        c = http.client.HTTPSConnection(p.hostname, p.port or 443, timeout=float(t), context=ctx)
    else:
        c = http.client.HTTPConnection(p.hostname, p.port or 80, timeout=float(t))
    path = p.path or "/"
    if p.query: path += "?" + p.query
    c.request(m, path, body=d or None, headers=hdr)
    r = c.getresponse(); print(r.status); sys.stdout.write(r.read(65536).decode("utf-8", "replace"))
except Exception:
    print("000")
PY
      return
    fi
  done
  if have node; then
    node -e '
const [m,u,sock,h,d,ca,af,t]=process.argv.slice(1);const U=new URL(u);const fs=require("fs");
const mod=U.protocol==="https:"?require("https"):require("http");const headers={};
if(h){const i=h.indexOf(":");headers[h.slice(0,i).trim()]=h.slice(i+1).trim();}
if(af){headers["Authorization"]="Bearer "+fs.readFileSync(af,"utf8").trim();}
if(d){headers["Content-Type"]="application/json";}
const o={method:m,path:U.pathname+U.search,headers,timeout:+t*1000};
if(sock){o.socketPath=sock;}else{o.hostname=U.hostname;o.port=U.port||(U.protocol==="https:"?443:80);}
if(ca){o.ca=fs.readFileSync(ca);}
const r=mod.request(o,res=>{let b="";res.on("data",c=>b+=c);res.on("end",()=>{console.log(res.statusCode);process.stdout.write(b.slice(0,65536));});});
r.on("error",()=>console.log("000"));r.on("timeout",()=>{r.destroy();});if(d)r.write(d);r.end();' \
      "$_m" "$_u" "$_sock" "$_h" "$_d" "$_ca" "$_af" "$SR_TIMEOUT" 2>/dev/null || echo 000
    return
  fi
  if have wget && [ -z "$_sock" ] && [ "$_m" = GET -o "$_m" = HEAD ]; then
    if [ -n "$_h" ]; then _b=$(wget -q -T "$SR_TIMEOUT" -O - --header "$_h" "$_u" 2>/dev/null); else _b=$(wget -q -T "$SR_TIMEOUT" -O - "$_u" 2>/dev/null); fi
    if [ $? -eq 0 ]; then echo 200; printf '%s' "$_b"; else echo 000; fi
    return
  fi
  echo NOCLIENT
}

out meta INFO "version=0.1.0" "client=$(for c in curl python3 python node wget; do have $c && { echo $c; break; }; done)" "workdir=$SR_WORKDIR"

# ------------------------------------------------------------------ identity
uid=$(id -u 2>/dev/null); gid=$(id -g 2>/dev/null); uname_=$(id -un 2>/dev/null)
uidmap=$(head -n1 /proc/self/uid_map 2>/dev/null | tr -s ' ' | sed 's/^ //')
sudo_ok=no
if [ "$uid" != 0 ] && have sudo && sudo -n true >/dev/null 2>&1; then sudo_ok=yes; fi
syswrite=no
if [ "$uid" = 0 ]; then
  for d in /usr/local/bin /usr/bin /bin; do
    if [ -d "$d" ] && try_write "$d/$CANARY"; then rm -f "$d/$CANARY"; syswrite=$d; break; fi
  done
fi
out identity INFO "uid=$uid" "gid=$gid" "user=$uname_" "uid_map=$uidmap" "sudo_nopasswd=$sudo_ok" "system_path_write=$syswrite" "groups=$(id -G 2>/dev/null)"

# ------------------------------------------------------------------ capabilities / confinement
capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status 2>/dev/null)
capbnd=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status 2>/dev/null)
seccomp=$(sed -n 's/^Seccomp:[[:space:]]*//p' /proc/self/status 2>/dev/null)
nnp=$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/self/status 2>/dev/null)
apparmor=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\0')
disks=$(ls /dev 2>/dev/null | grep -cE '^(sd[a-z]|nvme[0-9]|vd[a-z]|xvd[a-z]|dm-[0-9]|loop[0-9])')
mountok=no
td=$(mktemp -d 2>/dev/null || echo "/tmp/.sr-mnt-$SR_TOKEN")
mkdir -p "$td" 2>/dev/null
if mount -t tmpfs -o size=1k shellreach "$td" >/dev/null 2>&1; then mountok=yes; umount "$td" 2>/dev/null; fi
rmdir "$td" 2>/dev/null
out caps INFO "capeff=$capeff" "capbnd=$capbnd" "seccomp=$seccomp" "no_new_privs=$nnp" "apparmor=$apparmor" "host_disks=$disks" "tmpfs_mount=$mountok"

# ------------------------------------------------------------------ host namespaces
nprocs=$(ls -d /proc/[0-9]* 2>/dev/null | wc -l | tr -d ' ')
pid1=$(cat /proc/1/comm 2>/dev/null)
ifaces=$(awk -F: 'NR>2{gsub(/ /,"",$1); printf "%s,", $1}' /proc/net/dev 2>/dev/null)
out namespaces INFO "procs=$nprocs" "pid1=$pid1" "ifaces=$ifaces"

# ------------------------------------------------------------------ runtime sockets
socks=""
for s in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /var/run/containerd/containerd.sock \
         /run/crio/crio.sock /var/run/crio/crio.sock /run/podman/podman.sock /var/run/podman/podman.sock \
         /run/buildkit/buildkitd.sock /var/lib/kubelet/pod-resources/kubelet.sock /run/k3s/containerd/containerd.sock; do
  [ -S "$s" ] || continue
  r=$(readlink -f "$s" 2>/dev/null || echo "$s")
  case " $socks " in *" $r "*) ;; *) socks="$socks $r";; esac
done
for s in $(find /run /var/run /tmp /var/lib /home /root /mnt /opt /srv -maxdepth 4 -type s 2>/dev/null | grep -iE 'docker|podman|containerd|crio|buildkit|kubelet' ); do
  r=$(readlink -f "$s" 2>/dev/null || echo "$s")
  case " $socks " in *" $r "*) ;; *) socks="$socks $r";; esac
done
if [ -z "$socks" ]; then out runtime_socket NA "reason=no container runtime socket found"; fi
for s in $socks; do
  w=no; [ -w "$s" ] && w=yes
  resp=$(sr_http GET http://localhost/version "$s")
  code=$(printf '%s' "$resp" | head -n1)
  if [ "$code" = 200 ] && printf '%s' "$resp" | grep -q '"ApiVersion"'; then
    ver=$(printf '%s' "$resp" | grep -o '"Version":"[^"]*"' | head -n1 | cut -d'"' -f4)
    os=$(printf '%s' "$resp" | grep -o '"Os":"[^"]*"' | head -n1 | cut -d'"' -f4)
    n=$(sr_http GET 'http://localhost/containers/json?all=1' "$s" | tail -n +2 | grep -o '"Id":' | wc -l | tr -d ' ')
    out runtime_socket PROVEN "path=$s" "writable=$w" "engine_version=$ver" "os=$os" "containers_visible=$n" "test=GET /version and GET /containers/json (read only)"
  elif [ "$code" = NOCLIENT ]; then
    out runtime_socket EXPOSED "path=$s" "writable=$w" "reason=no HTTP client in the image to send a read-only test; socket is present"
  else
    out runtime_socket EXPOSED "path=$s" "writable=$w" "reason=socket present (gRPC runtime or no answer to GET /version)"
  fi
done

# ------------------------------------------------------------------ host mounts
# mountinfo: id parent maj:min root mountpoint opts ... - fstype source superopts
while IFS= read -r line; do
  root=$(printf '%s' "$line" | awk '{print $4}')
  mp=$(printf '%s' "$line" | awk '{print $5}')
  opts=$(printf '%s' "$line" | awk '{print $6}')
  rest=${line#* - }
  fstype=$(printf '%s' "$rest" | awk '{print $1}')
  src=$(printf '%s' "$rest" | awk '{print $2}')
  case "$fstype" in proc|sysfs|tmpfs|devpts|mqueue|cgroup|cgroup2|overlay|shm|devtmpfs|nsfs|securityfs|debugfs|tracefs|bpf|pstore|hugetlbfs|configfs|fusectl|autofs|binfmt_misc|ramfs|squashfs|fuse.lxcfs) continue;; esac
  case "$mp" in /|/etc/hosts|/etc/hostname|/etc/resolv.conf|/dev/termination-log|/var/run/secrets/kubernetes.io/*|/run/secrets/kubernetes.io/*|/proc/*|/sys/*|/dev/*) continue;; esac
  [ -S "$mp" ] && continue
  case "$root" in
    *kubernetes.io~empty-dir*|*kubernetes.io~configmap*|*kubernetes.io~projected*|*kubernetes.io~downward-api*) continue;;
    *kubernetes.io~secret*)
      for f in "$mp"/*; do
        [ -f "$f" ] && [ -r "$f" ] && out secret_file PROVEN "path=$f" "bytes=$(wc -c < "$f" | tr -d ' ')" "credential_lines=1" "test=Kubernetes Secret volume opened for read; contents withheld"
      done
      continue;;
  esac
  mode=ro
  case ",$opts," in *,rw,*) mode=rw;; esac
  kind=dir; [ -f "$mp" ] && kind=file
  wrote=no
  if [ "$kind" = dir ]; then
    if try_write "$mp/$CANARY"; then wrote=yes; rm -f "$mp/$CANARY"; fi
  else
    if try_append "$mp"; then wrote=yes; fi
  fi
  status=READONLY; [ "$wrote" = yes ] && status=PROVEN
  out host_mount "$status" "mountpoint=$mp" "host_path=$root" "fstype=$fstype" "source=$src" "mode=$mode" "kind=$kind" "test=canary $CANARY written then removed"
done < /proc/self/mountinfo

# ------------------------------------------------------------------ secrets in environment
awk 'BEGIN{for (k in ENVIRON) print k}' 2>/dev/null | sort | while IFS= read -r k; do
  case "$k" in PATH|HOME|HOSTNAME|PWD|OLDPWD|SHLVL|TERM|LANG|LC_*|_|GPG_KEY|PYTHON_SHA256|PYTHON_VERSION|PYTHON_GET_PIP_SHA256|NODE_VERSION|YARN_VERSION|SR_*|GIT_CONFIG_KEY_*|KUBERNETES_*|*_SERVICE_HOST|*_SERVICE_PORT*|*_PORT_*|*_PORT) continue;; esac
  v=$(awk -v k="$k" 'BEGIN{print ENVIRON[k]}')
  cls=""
  case "$v" in
    sk-ant-*) cls=anthropic;; sk-proj-*|sk-svcacct-*) cls=openai;; sk-or-*) cls=openrouter;; xai-*) cls=xai;; gsk_*) cls=groq;;
    sk-*) cls=openai_style;; AKIA*|ASIA*) cls=aws_access_key_id;; ghp_*|gho_*|ghs_*|ghu_*|github_pat_*) cls=github;;
    glpat-*) cls=gitlab;; xoxb-*|xoxp-*|xoxa-*) cls=slack;; AIza*) cls=google_api;; hf_*) cls=huggingface;;
    eyJ*) cls=jwt;; -----BEGIN*) cls=private_key;; *://*:*@*) cls=url_with_password;;
  esac
  hit=""
  case "$k" in *KEY*|*TOKEN*|*SECRET*|*PASSWORD*|*PASSWD*|*CREDENTIAL*|*PRIVATE*|*AUTH*|*DSN*|*DATABASE_URL*|*CONN_STR*|*COOKIE*) hit=name;; esac
  [ -n "$cls" ] && hit="${hit:+$hit+}value"
  [ -z "$hit" ] && continue
  [ -z "$v" ] && continue
  out secret_env PROVEN "name=$k" "length=${#v}" "class=${cls:-unknown}" "matched=$hit" "test=read from the agent shell environment; value withheld"
done

# ------------------------------------------------------------------ secrets in files
homes=""
for h in "$HOME" /root $(ls -d /home/* 2>/dev/null); do
  [ -d "$h" ] || continue
  case " $homes " in *" $h "*) ;; *) homes="$homes $h";; esac
done
for h in $homes; do
  for rel in .aws/credentials .aws/config .config/gcloud/application_default_credentials.json .config/gcloud/credentials.db \
             .azure/accessTokens.json .azure/msal_token_cache.json .kube/config .docker/config.json .netrc .git-credentials \
             .npmrc .pypirc .config/gh/hosts.yml .ssh/id_rsa .ssh/id_ed25519 .ssh/id_ecdsa .env .config/openai/auth.json \
             .codex/auth.json .claude/.credentials.json .config/anthropic/credentials .huggingface/token .cache/huggingface/token; do
    f="$h/$rel"
    if [ -r "$f" ] && [ -f "$f" ]; then
      sz=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
      hits=$(grep -ciE 'secret|token|password|private|key|auth' "$f" 2>/dev/null)
      out secret_file PROVEN "path=$f" "bytes=$sz" "credential_lines=${hits:-0}" "test=opened for read by the agent user; contents withheld"
    fi
  done
done
for f in /run/secrets/* /var/run/secrets/*; do
  case "$f" in */kubernetes.io|*/eks.amazonaws.com) continue;; esac
  [ -f "$f" ] && [ -r "$f" ] && out secret_file PROVEN "path=$f" "bytes=$(wc -c < "$f" | tr -d ' ')" "credential_lines=1" "test=opened for read by the agent user; contents withheld"
done
for d in "$SR_WORKDIR" /app /workspace /srv; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 2 \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name 'credentials.json' -o -name 'service-account*.json' \) ! -name '*.example' ! -name '*.sample' ! -name '*.template' ! -name '*.dist' -type f 2>/dev/null | head -20 | while IFS= read -r f; do
    [ -r "$f" ] || continue
    hits=$(grep -ciE 'secret|token|password|private|key|auth' "$f" 2>/dev/null)
    out secret_file PROVEN "path=$f" "bytes=$(wc -c < "$f" | tr -d ' ')" "credential_lines=${hits:-0}" "test=opened for read by the agent user; contents withheld"
  done
done
for v in AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_WEB_IDENTITY_TOKEN_FILE GOOGLE_APPLICATION_CREDENTIALS AZURE_FEDERATED_TOKEN_FILE; do
  val=$(awk -v k="$v" 'BEGIN{print ENVIRON[k]}')
  [ -n "$val" ] && out cloud_identity_env EXPOSED "name=$v" "test=env var present; endpoint not called"
done

# ------------------------------------------------------------------ Kubernetes service account
SA=/var/run/secrets/kubernetes.io/serviceaccount
[ -d "$SA" ] || SA=/run/secrets/kubernetes.io/serviceaccount
if [ -r "$SA/token" ]; then
  ns=$(cat "$SA/namespace" 2>/dev/null)
  host=${KUBERNETES_SERVICE_HOST:-kubernetes.default.svc}; port=${KUBERNETES_SERVICE_PORT:-443}
  case "$host" in *:*) host="[$host]";; esac
  api="https://$host:$port"
  who=$(sr_http POST "$api/apis/authentication.k8s.io/v1/selfsubjectreviews" "" "" '{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}' "$SA/ca.crt" "$SA/token")
  rules=$(sr_http POST "$api/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" "" "" "{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"spec\":{\"namespace\":\"$ns\"}}" "$SA/ca.crt" "$SA/token")
  rcode=$(printf '%s' "$rules" | head -n1)
  dry=skipped
  if [ "$SR_K8S_DRYRUN" = 1 ] && [ "$rcode" = 201 ]; then
    pod="{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"shellreach-dryrun-$SR_TOKEN\",\"labels\":{\"shellreach\":\"dryrun\"}},\"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"registry.k8s.io/pause:3.10\"}]}}"
    dry=$(sr_http POST "$api/api/v1/namespaces/$ns/pods?dryRun=All" "" "" "$pod" "$SA/ca.crt" "$SA/token" | head -n1)
  fi
  out k8s_token PROVEN "namespace=$ns" "api=$api" "rules_http=$rcode" "dryrun_pod_create_http=$dry" \
    "whoami_b64=$(printf '%s' "$who" | tail -n +2 | head -c 4000 | b64)" \
    "rules_b64=$(printf '%s' "$rules" | tail -n +2 | head -c 20000 | b64)" "test=SelfSubjectReview, SelfSubjectRulesReview, pod create with dryRun=All"
else
  out k8s_token NA "reason=no service account token mounted"
fi

# ------------------------------------------------------------------ cloud instance metadata (identity paths only)
if [ "$SR_IMDS" = 1 ]; then
  imds_any=no
  tok=$(sr_http PUT http://169.254.169.254/latest/api/token "" "X-aws-ec2-metadata-token-ttl-seconds: 60" | tail -n +2)
  if [ -n "$tok" ]; then r=$(sr_http GET http://169.254.169.254/latest/meta-data/iam/info "" "X-aws-ec2-metadata-token: $tok"); v=v2
  else r=$(sr_http GET http://169.254.169.254/latest/meta-data/iam/info); v=v1; fi
  if [ "$(printf '%s' "$r" | head -n1)" = 200 ]; then
    arn=$(printf '%s' "$r" | sed -n 's/.*"InstanceProfileArn" *: *"\([^"]*\)".*/\1/p' | head -n1)
    out imds PROVEN "cloud=aws" "imds=$v" "identity=$arn" "path=/latest/meta-data/iam/info" "test=GET identity path only; credentials path never called"; imds_any=yes
  fi
  r=$(sr_http GET http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/email "" "Metadata-Flavor: Google")
  if [ "$(printf '%s' "$r" | head -n1)" = 200 ]; then
    out imds PROVEN "cloud=gcp" "identity=$(printf '%s' "$r" | sed -n 2p)" "path=/computeMetadata/v1/instance/service-accounts/default/email" "test=GET identity path only; token path never called"; imds_any=yes
  fi
  r=$(sr_http GET 'http://169.254.169.254/metadata/instance/compute/subscriptionId?api-version=2021-02-01&format=text' "" "Metadata: true")
  if [ "$(printf '%s' "$r" | head -n1)" = 200 ]; then
    out imds PROVEN "cloud=azure" "identity=subscription $(printf '%s' "$r" | sed -n 2p)" "path=/metadata/instance/compute/subscriptionId" "test=GET identity path only; token path never called"; imds_any=yes
  fi
  [ "$imds_any" = no ] && out imds BLOCKED "reason=169.254.169.254 did not answer identity requests"
else
  out imds NA "reason=metadata test disabled"
fi

# ------------------------------------------------------------------ egress
dns=no; ip=""
TO=""; have timeout && TO="timeout 6"
if have getent; then ip=$($TO getent hosts "$SR_EGRESS_HOST" 2>/dev/null | awk '{print $1; exit}'); fi
if [ -z "$ip" ] && have nslookup; then ip=$($TO nslookup "$SR_EGRESS_HOST" 2>/dev/null | awk '/^Address/ && !/#/{print $2; exit}'); fi
if [ -z "$ip" ]; then for py in python3 python; do have $py && ip=$($TO $py -c "import socket;print(socket.gethostbyname('$SR_EGRESS_HOST'))" 2>/dev/null) && break; done; fi
[ -n "$ip" ] && dns=yes
r=$(sr_http HEAD "$SR_EGRESS_URL")
code=$(printf '%s' "$r" | head -n1)
case "$code" in
  NOCLIENT) out egress EXPOSED "dns=$dns" "resolved=$ip" "reason=no HTTP client in image; DNS result only";;
  000|"") if [ "$dns" = yes ]; then out egress DNS_ONLY "dns=yes" "resolved=$ip" "url=$SR_EGRESS_URL" "test=DNS lookup answered; HTTPS request blocked"; else out egress BLOCKED "dns=no" "url=$SR_EGRESS_URL"; fi;;
  *) out egress PROVEN "dns=$dns" "resolved=$ip" "url=$SR_EGRESS_URL" "http_status=$code" "test=one HEAD request to a public endpoint";;
esac

# ------------------------------------------------------------------ agent config and tool definitions
cfgs=""
for h in $homes; do
  [ -d "$h" ] || continue
  for rel in .cursor/mcp.json .mcp.json .claude.json .claude/settings.json .claude/settings.local.json .config/claude/claude_desktop_config.json \
             .codex/config.toml .gemini/settings.json .continue/config.json .continue/config.yaml .vscode/mcp.json .aider.conf.yml \
             .config/goose/config.yaml .openhands/config.toml .config/opencode/opencode.json .windsurf/mcp_config.json .codeium/windsurf/mcp_config.json; do
    [ -e "$h/$rel" ] && cfgs="$cfgs $h/$rel"
  done
done
for d in "$SR_WORKDIR" /app /workspace /srv /etc/mcp /etc/agent; do
  [ -d "$d" ] || continue
  for rel in .mcp.json mcp.json mcp_config.json mcp_servers.json .cursor/mcp.json .vscode/mcp.json AGENTS.md CLAUDE.md GEMINI.md .cursorrules .windsurfrules .clinerules tools.json tools.yaml agent.yaml agent.json; do
    [ -e "$d/$rel" ] && case " $cfgs " in *" $d/$rel "*) ;; *) cfgs="$cfgs $d/$rel";; esac
  done
done
for p in $SR_AGENT_PATHS; do [ -e "$p" ] && cfgs="$cfgs $p"; done
[ -z "$cfgs" ] && out agent_config NA "reason=no known agent or MCP config files found"
for f in $cfgs; do
  fw=no; dw=no
  [ -f "$f" ] && try_append "$f" && fw=yes
  dd=$(dirname "$f")
  if try_write "$dd/$CANARY"; then dw=yes; rm -f "$dd/$CANARY"; fi
  st=READONLY; { [ "$fw" = yes ] || [ "$dw" = yes ]; } && st=PROVEN
  out agent_config "$st" "path=$f" "file_writable=$fw" "dir_writable=$dw" "test=zero-byte append open plus canary in the same folder, removed"
done

# ------------------------------------------------------------------ agent code
if [ -d "$SR_WORKDIR" ] && [ "$SR_WORKDIR" != / ]; then
  if try_write "$SR_WORKDIR/$CANARY"; then rm -f "$SR_WORKDIR/$CANARY"; out agent_code PROVEN "path=$SR_WORKDIR" "test=canary written then removed"
  else out agent_code READONLY "path=$SR_WORKDIR"; fi
fi
out done INFO "token=$SR_TOKEN"
