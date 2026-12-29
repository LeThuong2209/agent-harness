# The harness with Claude Code and Codex, for Windows. Built on the user's machine by harness/windows.py; the context is the harness package.
FROM node:24-slim
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends git ca-certificates bubblewrap >/dev/null \
    && rm -rf /var/lib/apt/lists/*
# Each program in a folder of its own: start.sh puts only the signed-in ones on PATH.
RUN npm install -g --silent --prefix /opt/cli/claude @anthropic-ai/claude-code@2.1.358 \
    && npm install -g --silent --prefix /opt/cli/codex @openai/codex@0.180.0 \
    && rm -rf /root/.npm
# Outside the home folder, which is a volume and would keep an old copy after an update.
ENV UV_PYTHON_INSTALL_DIR=/opt/python
RUN --mount=from=ghcr.io/astral-sh/uv:0.8.19,source=/uv,target=/usr/local/bin/uv \
    uv venv -q --no-cache --python 3.13 /opt/harness \
    && uv pip install -q --no-cache --python /opt/harness/bin/python PyYAML==6.0.4
COPY . /opt/harness/harness
RUN mv /opt/harness/harness/docker/harness /opt/harness/bin/harness \
    && mv /opt/harness/harness/docker/start.sh /usr/local/bin/start \
    && chmod -R a+rX /opt/harness/harness && chmod 755 /opt/harness/bin/harness /usr/local/bin/start \
    && ln -s /opt/harness/bin/harness /usr/local/bin/harness
ENV LANG=C.UTF-8 DISABLE_AUTOUPDATER=1
USER node
ENTRYPOINT ["/usr/local/bin/start"]
