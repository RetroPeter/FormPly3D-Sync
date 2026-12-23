# FormPly3D Sync Server
# Build:  docker build -t formply3d-sync .
# Image:  statically linked Go binary on distroless, runs without root (UID 65532).

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=1.0.10
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/RetroPeter/FormPly3D-Sync/internal/server.Version=${VERSION}" \
      -o /out/formply-sync ./cmd/formply-sync \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/formply-sync-cli ./cmd/formply-sync-cli \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/formply-sync /out/formply-sync-cli /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/data /data
COPY LICENSE NOTICE.md THIRD_PARTY_LICENSES.md /usr/share/doc/formply3d-sync/
USER 65532:65532
ENV FORMPLY_DATA=/data \
    FORMPLY_MODE=https
VOLUME ["/data"]
EXPOSE 9090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/formply-sync", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/formply-sync"]
CMD ["serve"]
