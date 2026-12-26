FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/whispernight/vault4ai/internal/broker.Version=$VERSION" -o /out/vault4ai . \
 && mkdir -m 700 /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vault4ai /usr/local/bin/vault4ai
COPY --from=build --chown=65532:65532 /out/data /data
ENV VAULT4AI_HOME=/data
VOLUME /data
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["vault4ai", "health"]
ENTRYPOINT ["vault4ai"]
CMD ["serve"]
