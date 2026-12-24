# From the repository root:
#   docker build -f packaging/server/Dockerfile -t onceenv-server .
#   docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
#     -v onceenv-data:/data -v "$PWD/onceenv-server.toml:/etc/onceenv-server.toml:ro" -p 8443:8443 onceenv-server
# Add -p 9443:9443 -p 9444:9444 if you turn on grpc_listen and wire_listen.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/onceenv-server ./cmd/onceenv-server \
 && mkdir /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/onceenv-server /onceenv-server
# A new named volume takes this owner and mode.
COPY --from=build --chown=65532:65532 --chmod=700 /out/data /data
USER 65532:65532
VOLUME /data
ENTRYPOINT ["/onceenv-server"]
