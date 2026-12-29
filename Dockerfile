# Frontend build stage (Vite)
FROM docker.io/library/node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web-builder

WORKDIR /web

COPY package.json package-lock.json vite.config.js ./
RUN npm ci --ignore-scripts

COPY frontend ./frontend
RUN npm run build

# Go build stage
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-builder

WORKDIR /build

# Cache dependencies
COPY go.mod go.sum* ./
RUN go mod download

# Copy application source code
COPY . .

# Build static binary without CGO
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o tier-drop .

# Production stage
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

WORKDIR /app

# Copy executable and Vite-built static assets
COPY --from=go-builder --chown=nonroot:nonroot /build/tier-drop /app/tier-drop
COPY --from=web-builder --chown=nonroot:nonroot /web/public /app/public

# Run as non-privileged user (nonroot is UID 65532)
USER nonroot:nonroot

# Default environment configuration
ENV ADDR=:8080

EXPOSE 8080

ENTRYPOINT ["/app/tier-drop"]
