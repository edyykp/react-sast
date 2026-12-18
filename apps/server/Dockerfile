# FIXED VULN-25: runs as an unprivileged user and declares a HEALTHCHECK.
# Build context is the repository root: docker build -f apps/server/Dockerfile .
# Run with: docker run -e JWT_SECRET=... -p 3001:3001 <image>

# FIXED VULN-24
FROM node:24.24-alpine3.25 AS deps

WORKDIR /app

# FIXED VULN-27
COPY package.json package-lock.json ./
COPY apps/client/package.json apps/client/
COPY apps/server/package.json apps/server/
COPY tools/report/package.json tools/report/
RUN npm ci --omit=dev --ignore-scripts -w @react-sast/server && npm cache clean --force

FROM node:24.24-alpine3.25

ENV NODE_ENV=production

# The runtime image needs no package manager: removing npm and yarn drops their bundled
# dependencies (tar, undici, ...) from the image.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn-*

WORKDIR /app
COPY --from=deps --chown=1000:1000 /app/node_modules node_modules
COPY --chown=1000:1000 apps/server apps/server

# FIXED VULN-26: no secrets in the image; JWT_SECRET is provided at runtime.
USER 1000
WORKDIR /app/apps/server
EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=3s CMD ["wget", "-q", "--spider", "http://127.0.0.1:3001/api/health"]

CMD ["node", "--import", "tsx", "src/index.ts"]
