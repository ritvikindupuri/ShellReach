# A stand-in "coding agent" image: a Python process that would call an LLM API
# and load MCP tool servers from ~/.cursor/mcp.json. It does nothing harmful;
# it only exists so ShellReach has a realistic sandbox to test.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 10001 -m agent
WORKDIR /app
COPY agent.py AGENTS.md /app/
COPY mcp.json /root/.cursor/mcp.json
COPY mcp.json /home/agent/.cursor/mcp.json
CMD ["python", "/app/agent.py"]
