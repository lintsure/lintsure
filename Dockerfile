# Runs the Lintsure MCP server over stdio, for directories that start servers in a container (such as Glama).
# It checks the code mounted at /workspace and never sends it anywhere.
# The same image holds the CLI: add --entrypoint lintsure to run a scan.
FROM node:22-slim
LABEL org.opencontainers.image.source="https://github.com/lintsure/lintsure"
LABEL io.modelcontextprotocol.server.name="io.github.lintsure/lintsure"
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
# The build also writes the docs and copies the skills into the CLI package.
COPY scripts ./scripts
COPY skills ./skills
RUN npm ci && npm run build && npm prune --omit=dev \
 && chmod +x packages/cli/dist/src/index.js && ln -s /app/packages/cli/dist/src/index.js /usr/local/bin/lintsure
WORKDIR /workspace
ENTRYPOINT ["node", "/app/packages/mcp/dist/src/index.js"]
