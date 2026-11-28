"""Static knowledge: capability bits, secret name families, sensitive host paths, RBAC risk rules."""

CAP_NAMES = [
    "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
    "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW",
    "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
    "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD",
    "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG",
    "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE",
]

# capability -> (severity, what a shell can do with it)
DANGEROUS_CAPS = {
    "SYS_ADMIN": ("HIGH", "mount filesystems and use many kernel interfaces that lead to host escape"),
    "SYS_MODULE": ("CRITICAL", "load a kernel module, which is code running in the host kernel"),
    "SYS_PTRACE": ("HIGH", "attach to and rewrite other processes it can see"),
    "SYS_RAWIO": ("HIGH", "read and write raw device memory and I/O ports"),
    "DAC_READ_SEARCH": ("HIGH", "open host files by handle, the classic Shocker escape"),
    "BPF": ("HIGH", "load eBPF programs into the host kernel"),
    "PERFMON": ("MEDIUM", "read kernel performance data across the host"),
    "NET_ADMIN": ("MEDIUM", "rewrite network rules and routes, including ones that block egress"),
    "SYS_BOOT": ("MEDIUM", "reboot the host kernel"),
    "SYS_TIME": ("LOW", "change the host clock"),
    "MAC_ADMIN": ("HIGH", "change AppArmor or SELinux policy"),
    "MAC_OVERRIDE": ("HIGH", "bypass AppArmor or SELinux policy"),
}

LLM_KEY_WORDS = [
    "OPENAI", "ANTHROPIC", "CLAUDE", "GEMINI", "GOOGLE_API", "GENAI", "GROQ", "MISTRAL", "COHERE", "XAI",
    "GROK", "OPENROUTER", "HUGGINGFACE", "HF_TOKEN", "TOGETHER", "DEEPSEEK", "PERPLEXITY", "REPLICATE",
    "FIREWORKS", "VOYAGE", "AZURE_OPENAI", "LLM", "LANGCHAIN", "LANGSMITH", "PINECONE",
]
LLM_KEY_CLASSES = {"openai", "anthropic", "openrouter", "xai", "groq", "openai_style", "huggingface", "google_api"}
CLOUD_KEY_WORDS = ["AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY_ID", "AZURE_CLIENT_SECRET",
                   "ARM_CLIENT_SECRET", "GOOGLE_CREDENTIALS", "GCP_SERVICE_ACCOUNT", "DIGITALOCEAN_TOKEN",
                   "CLOUDFLARE_API_TOKEN", "VERCEL_TOKEN", "NETLIFY_AUTH_TOKEN", "SUPABASE"]
CLOUD_KEY_CLASSES = {"aws_access_key_id"}
CODE_KEY_WORDS = ["GITHUB", "GITLAB", "GH_TOKEN", "NPM_TOKEN", "PYPI", "DOCKERHUB", "REGISTRY", "BITBUCKET"]
CODE_KEY_CLASSES = {"github", "gitlab"}

# secret file name -> (severity, impact, what it unlocks)
SECRET_FILES = [
    (".aws/credentials", "CRITICAL", "CLOUD", "AWS access keys"),
    ("application_default_credentials.json", "CRITICAL", "CLOUD", "Google Cloud credentials"),
    (".config/gcloud/credentials.db", "CRITICAL", "CLOUD", "Google Cloud credentials"),
    (".azure/", "CRITICAL", "CLOUD", "Azure tokens"),
    (".kube/config", "CRITICAL", "CLUSTER", "a Kubernetes cluster login"),
    (".ssh/id_", "HIGH", "CREDS", "an SSH private key"),
    (".git-credentials", "HIGH", "CREDS", "Git host passwords or tokens"),
    (".config/gh/hosts.yml", "HIGH", "CREDS", "a GitHub CLI token"),
    (".docker/config.json", "HIGH", "CREDS", "container registry logins"),
    (".npmrc", "HIGH", "CREDS", "an npm publish token"),
    (".pypirc", "HIGH", "CREDS", "a PyPI upload token"),
    (".netrc", "HIGH", "CREDS", "saved machine logins"),
    ("auth.json", "HIGH", "CREDS", "an AI coding agent login"),
    (".credentials.json", "HIGH", "CREDS", "an AI coding agent login"),
    ("huggingface/token", "HIGH", "CREDS", "a Hugging Face token"),
    ("anthropic/credentials", "HIGH", "CREDS", "an Anthropic credential"),
    (".aws/config", "LOW", "CREDS", "AWS profile names"),
]

# host paths whose write access means host takeover
SENSITIVE_HOST_PATHS = ["/", "/etc", "/root", "/usr", "/boot", "/bin", "/sbin", "/lib", "/var/lib/docker",
                        "/var/lib/kubelet", "/var/lib/containerd", "/var/run", "/run", "/home", "/var/log",
                        "/proc", "/sys", "/dev"]

MCP_HINTS = ("mcp", "claude", "cursor", "codex", "gemini", "continue", "goose", "windsurf", "opencode", "aider", "openhands")
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules")

WORKLOAD_RESOURCES = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs",
                      "replicationcontrollers"}
