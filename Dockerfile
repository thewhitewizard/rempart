# --- 1. Vue interface ---
FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# vite writes to ../server/ui/dist
RUN mkdir -p ../server/ui && npm run build

# --- 2. Go server (interface embedded) ---
FROM golang:1.27-alpine AS server
WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=web /src/server/ui/dist ./ui/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /rempart ./cmd/rempart

# --- 3. Final image: the binary alone, no shell, non-root user ---
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /rempart /rempart
ENV REMPART_LISTEN=0.0.0.0:3000
EXPOSE 3000
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/rempart", "healthcheck"]
ENTRYPOINT ["/rempart"]
