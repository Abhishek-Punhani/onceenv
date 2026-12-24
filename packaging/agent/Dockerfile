# From the repository root:
#   docker build -f packaging/agent/Dockerfile -t onceenv-agent .
# Then push it where your clusters can get it, and give that name, best with its
# digest, to `onceenv cluster add --image`.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/onceenv-agent ./cmd/onceenv-agent

# No shell and no other program next to production keys.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/onceenv-agent /onceenv-agent
USER 65532:65532
ENTRYPOINT ["/onceenv-agent"]
