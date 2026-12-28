# syntax=docker/dockerfile:1
#
# The gateway as a container image: the `homebase` binary and nothing else
# (no shell, no package manager), running as a user that is not root.
#
#   docker build -t homebase .
#   docker run -d --name homebase -p 8787:8787 -v homebase:/var/lib/homebase homebase
#   docker exec homebase homebase client add laptop
#
# The registry is one SQLite database in /var/lib/homebase: give it a volume
# on a local disk (on AWS, an EBS volume), never a network filesystem, and
# run one container on it. See "In a container" in the README.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p homebase \
    && install -D -m 0755 target/release/homebase /out/usr/bin/homebase \
    # The state directory and the admin socket's directory, made here
    # because the image below has nothing to make them with. Each is copied
    # by way of the directory above it, which is what keeps its mode.
    && install -d -m 0700 /out/state/homebase /out/run/homebase

# glibc, the system's certificate authorities, and a user `nonroot` (65532).
FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="homebase" \
      org.opencontainers.image.description="Self-hosted passthrough gateway for inference providers" \
      org.opencontainers.image.source="https://github.com/tjameswilliams/ai-homebase" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=build /out/usr/bin/homebase /usr/bin/homebase
COPY --from=build --chown=65532:65532 /out/state/ /var/lib/
COPY --from=build --chown=65532:65532 /out/run/ /run/

# The registry and, unless a KMS key is named, the master key live in the
# state directory. The admin socket is kept off the volume. The log is JSON,
# for whatever collects the container's output.
ENV HOMEBASE_STATE_DIR=/var/lib/homebase \
    HOMEBASE_SOCKET=/run/homebase/homebase.sock \
    HOMEBASE_LOG_FORMAT=json

VOLUME /var/lib/homebase
EXPOSE 8787
USER 65532:65532

# Answers when the gateway does: `status` asks it over the admin socket.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/bin/homebase", "status"]

# The gateway lets streams under way finish for up to two minutes when it is
# stopped: give it that long (`docker stop -t 130`, or a stop timeout of 120
# seconds in an ECS task definition).
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/bin/homebase"]
# On every address of the container, since only its own loopback would
# otherwise be served. With no client key, a gateway that listens there
# refuses every inference request until one is made.
CMD ["serve", "--listen", "0.0.0.0:8787"]
