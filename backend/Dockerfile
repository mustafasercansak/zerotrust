FROM golang:1.26-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o server ./cmd/server

FROM alpine:3.21
WORKDIR /app

# The ID is fixed because the owner of the JWT signing key gives exactly this one
# read access (infra/scripts/grant-key-access.sh).
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 app \
    && adduser -S -u 10001 -G app app

COPY --from=builder /app/server .
COPY --from=builder /app/migrations ./migrations

# Profile pictures. The service user must own the directory; a named volume
# mounted here for the first time takes over the ownership.
RUN mkdir -p uploads/avatars && chown -R app:app uploads

USER app

EXPOSE 8080

ENTRYPOINT ["./server"]
