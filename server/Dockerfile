FROM golang:1.26.12-alpine3.24 AS builder

ARG VERSION

WORKDIR /app

RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN go build -ldflags "-X tukuyomi/internal/buildinfo.Version=${VERSION}" -o server /app/cmd/server
RUN CGO_ENABLED=0 go install github.com/maxmind/geoipupdate/v7/cmd/geoipupdate@v7.1.1

FROM alpine:3.25.0

WORKDIR /app

RUN apk add --no-cache bash curl python3 ca-certificates docker-cli docker-cli-buildx

COPY --from=builder /app/server .
COPY --from=builder /go/bin/geoipupdate /app/bin/geoipupdate

RUN addgroup -g 10001 tukuyomi \
    && adduser -D -H -h /app -u 10001 -G tukuyomi tukuyomi \
    && mkdir -p /app/conf /app/db /app/audit /app/cache /app/data \
    && chown tukuyomi:tukuyomi /app/conf /app/db /app/audit /app/cache /app/data

# Docker Compose replaces this user with PUID and GUID.
USER 10001:10001

EXPOSE 9090

CMD ["/app/server"]
