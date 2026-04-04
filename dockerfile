# -------- Build Stage --------
FROM golang:1.25.6-alpine AS builder

WORKDIR /app

# Install git (needed for some Go modules)
RUN apk add --no-cache git

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source
COPY . .

# Build binary
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
    -ldflags="-s -w -X github.com/Shayan-Fincher/NebulaCertServer/cmd.Version=${VERSION}" \
    -o nebula-cert-server . && \
    chmod +x nebula-cert-server  

# -------- Runtime Stage --------
FROM gcr.io/distroless/static:nonroot

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/nebula-cert-server /usr/local/bin/nebula-cert-server

USER nonroot:nonroot

# Run
ENTRYPOINT ["nebula-cert-server"]
