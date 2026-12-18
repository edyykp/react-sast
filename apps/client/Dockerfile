# FIXED VULN-28: pinned base images, unprivileged nginx (listens on 8080, see nginx.conf) and a HEALTHCHECK.
# Build context is the repository root: docker build -f apps/client/Dockerfile .
FROM node:24.24-alpine3.25 AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/client/package.json apps/client/
COPY apps/server/package.json apps/server/
COPY tools/report/package.json tools/report/
RUN npm ci --ignore-scripts
COPY apps/client apps/client
RUN npm run build -w @react-sast/client

FROM nginx:1.31-alpine
COPY apps/client/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/apps/client/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["wget", "-q", "--spider", "http://127.0.0.1:8080/"]
