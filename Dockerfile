# Build stage
ARG GO_VERSION=1.27.4
FROM golang:${GO_VERSION}-alpine AS builder

WORKDIR /build

# Install security certificates for build-time fetching if needed
RUN apk add --no-cache ca-certificates

# Cache dependencies
COPY go.mod go.sum* ./
RUN go mod download

# Copy application source code
COPY . .

# Build static binary without CGO
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o tier-drop .

# Production stage
FROM gcr.io/distroless/static-debian13:nonroot

WORKDIR /app

# Copy executable and static assets
COPY --from=builder --chown=nonroot:nonroot /build/tier-drop /app/tier-drop
COPY --from=builder --chown=nonroot:nonroot /build/public /app/public

# Run as non-privileged user (nonroot is UID 65532)
USER nonroot:nonroot

# Default environment configuration
ENV ADDR=:8080

EXPOSE 8080

ENTRYPOINT ["/app/tier-drop"]

