# The published image: the release's own server binary on Alpine, nothing
# compiled or run while it builds, so one machine builds both architectures.
# docker/context.sh prepares the build context.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG TARGETARCH
COPY --chmod=0755 $TARGETARCH/hyperdrop-server /usr/local/bin/hyperdrop-server
COPY LICENSE THIRD-PARTY-NOTICES.txt /usr/share/doc/hyperdrop-server/
# A new named volume takes the owner of the directory it is mounted over.
COPY --chown=10001:10001 data /data
VOLUME /data
EXPOSE 80 443
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s \
  CMD wget -q -O /dev/null http://127.0.0.1/api/health || exit 1
ENTRYPOINT ["hyperdrop-server"]
