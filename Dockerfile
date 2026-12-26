# The static binary next to git and an ssh client, which it calls.
#
#   docker run -v ./repos.toml:/etc/agentic-git/repos.toml:ro \
#     -v git:/var/lib/agentic-git IMAGE mirror -once=false
#
# Everything it writes goes to /var/lib/agentic-git. The root file system can be
# read-only, and any uid that owns that directory will do.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
      go build -trimpath -ldflags "-s -w" -o /out/agentic-git ./cmd/agentic-git

FROM alpine:3.23
RUN apk add --no-cache git openssh-client-default ca-certificates \
 && mkdir -p /etc/agentic-git /var/lib/agentic-git \
 && chown 65532:65532 /var/lib/agentic-git && chmod 0700 /var/lib/agentic-git
COPY --from=build /out/agentic-git /usr/local/bin/agentic-git
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/agentic-git"]
CMD ["help"]
