# The harness with Claude Code and Codex, for Windows. Built on the user's machine by install.cmd.
FROM node:24-slim
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends git ca-certificates bubblewrap >/dev/null \
    && rm -rf /var/lib/apt/lists/*
# Each program in a folder of its own: start.sh puts only the signed-in ones on PATH.
RUN npm install -g --silent --prefix /opt/cli/claude @anthropic-ai/claude-code@2.1.358 \
    && npm install -g --silent --prefix /opt/cli/codex @openai/codex@0.180.0 \
    && rm -rf /root/.npm
# Outside the home folder, which is a volume and would keep an old copy after an update.
ENV UV_TOOL_DIR=/opt/harness UV_TOOL_BIN_DIR=/usr/local/bin UV_PYTHON_INSTALL_DIR=/opt/python
COPY pyproject.toml README.md /src/
COPY bin /src/bin
COPY harness /src/harness
RUN --mount=from=ghcr.io/astral-sh/uv:0.8.19,source=/uv,target=/usr/local/bin/uv \
    uv tool install -q --no-cache --python 3.13 /src && rm -rf /src
COPY windows/start.sh /usr/local/bin/start
RUN chmod 755 /usr/local/bin/start
ENV LANG=C.UTF-8 DISABLE_AUTOUPDATER=1
USER node
ENTRYPOINT ["/usr/local/bin/start"]
