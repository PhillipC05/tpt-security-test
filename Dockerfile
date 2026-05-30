# ---------- build stage ----------
FROM golang:1.25-alpine AS build

RUN apk --no-cache add git ca-certificates

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /tpt ./cmd/tpt

# ---------- runtime stage ----------
FROM alpine:3.21

RUN apk --no-cache add ca-certificates tzdata

COPY --from=build /tpt /usr/local/bin/tpt
COPY mappings/  /app/mappings/
COPY templates/ /app/templates/

WORKDIR /app

# Data volume — mount here to persist the SQLite database
VOLUME ["/data"]

EXPOSE 4242

ENTRYPOINT ["tpt"]
CMD ["serve", "--db", "/data/tpt.db", "--port", "4242"]
