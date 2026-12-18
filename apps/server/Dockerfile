# VULN-25: no USER and no HEALTHCHECK, so the container runs as root. Trivy reports this at line 1.
# Intentionally insecure image definition (ground truth for the Hadolint / Trivy comparison).
# Build context is the repository root: docker build -f apps/server/Dockerfile .

# VULN-24
FROM node:latest

WORKDIR /app

# VULN-26
ENV JWT_SECRET="Zm9vYmFyLXN1cGVyLXNlY3JldC1rZXktMjAyNA9x7Qw2Lp"

# VULN-27
RUN apt-get update && apt-get install -y curl
ADD . /app
RUN npm install

EXPOSE 3001

CMD ["npx", "tsx", "apps/server/src/index.ts"]
