# Intentionally insecure image definition (VULN-28). Build context is the repository root.
FROM node:24 AS build
WORKDIR /app
COPY . .
RUN npm install && npm run build -w @react-sast/client

FROM nginx:latest
COPY --from=build /app/apps/client/dist /usr/share/nginx/html
EXPOSE 80
