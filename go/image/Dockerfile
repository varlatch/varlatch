# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
#
# The single-container image of a Go installation (ADR-0059 Decision 8;
# ADR-0076 slice L1): ghcr.io/varlatch/varlatchd, a small PID 1 launcher
# plus the verified seed release in one distroless image.
#
#   /opt/varlatch/launcher    the launcher (ENTRYPOINT, multi-call by argv[0])
#   /opt/varlatch/varlatchd   symlink to launcher (shim)
#   /opt/varlatch/varlatch    symlink to launcher (shim)
#   /opt/varlatch/seed/       the release the image was built from:
#                             varlatchd, varlatch, release.json,
#                             SEED-SHA256SUMS, SEED-SHA256SUMS.sigstore.json
#                             (or UNSIGNED in development builds)
#   /opt/varlatch/trusted_root.json  baked Sigstore trusted root (signed images)
#   /var/lib/varlatch         the data directory, a volume, the image user's
#   /var/lib/varlatch-runtime empty mountpoint for the runtime volume (65532)
#   /etc/varlatch/varlatchd.conf   the configuration: mounted, read-only
#   /keys                     where the Root KEK and the Backup Encryption Key
#                             are mounted as files (Docker or Coolify secrets),
#                             never environment variables: varlatchd refuses
#                             to start with a key in its environment, and the
#                             CLI here (VARLATCH_IMAGE) refuses to run with
#                             one (go/lib/keyenv)
#
# It runs as uid and gid 65532 (distroless's nonroot). go/image/build.sh
# builds it from the release's own binaries, given as the named build
# context "assets", with the repository as the context for the licenses and
# notices. UNSIGNED=true is for development, CI and verify-varlatch images
# only; the release gate refuses to publish any image carrying UNSIGNED.

FROM --platform=$BUILDPLATFORM busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS prep
ARG UNSIGNED=false
RUN mkdir -p /out/data /out/runtime /out/conf /out/keys /out/opt /out/seed \
    && ln -s launcher /out/opt/varlatchd \
    && ln -s launcher /out/opt/varlatch
RUN --mount=type=bind,from=assets,target=/assets \
    set -eu; \
    cp /assets/release.json /out/seed/release.json; \
    cp /assets/SEED-SHA256SUMS /out/seed/SEED-SHA256SUMS; \
    chmod 0444 /out/seed/release.json /out/seed/SEED-SHA256SUMS; \
    if [ "$UNSIGNED" = "true" ]; then \
      [ ! -e /assets/SEED-SHA256SUMS.sigstore.json ] || { echo "UNSIGNED=true cannot include SEED-SHA256SUMS.sigstore.json" >&2; exit 1; }; \
      printf 'unsigned development image\n' > /out/seed/UNSIGNED; \
      chmod 0444 /out/seed/UNSIGNED; \
    elif [ "$UNSIGNED" = "false" ]; then \
      [ -f /assets/SEED-SHA256SUMS.sigstore.json ] || { echo "missing SEED-SHA256SUMS.sigstore.json (pass UNSIGNED=true for a development image)" >&2; exit 1; }; \
      [ -f /assets/trusted_root.json ] || { echo "missing trusted_root.json (pass UNSIGNED=true for a development image)" >&2; exit 1; }; \
      cp /assets/SEED-SHA256SUMS.sigstore.json /out/seed/SEED-SHA256SUMS.sigstore.json; \
      cp /assets/trusted_root.json /out/opt/trusted_root.json; \
      chmod 0444 /out/seed/SEED-SHA256SUMS.sigstore.json /out/opt/trusted_root.json; \
    else \
      echo "UNSIGNED must be true or false, got $UNSIGNED" >&2; exit 1; \
    fi

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION
ARG TARGETARCH
COPY --from=prep /out/opt/ /opt/varlatch/
COPY --from=prep /out/seed/ /opt/varlatch/seed/
COPY --from=assets --chmod=0555 launcher-${VERSION}-linux-${TARGETARCH} /opt/varlatch/launcher
COPY --from=assets --chmod=0555 varlatchd-${VERSION}-linux-${TARGETARCH} /opt/varlatch/seed/varlatchd
COPY --from=assets --chmod=0555 varlatch-${VERSION}-linux-${TARGETARCH} /opt/varlatch/seed/varlatch
COPY --chmod=0444 LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/varlatch/
COPY --chmod=0444 LICENSES/AGPL-3.0-or-later.txt LICENSES/Apache-2.0.txt /usr/share/doc/varlatch/LICENSES/
# The data directory is the image user's and nobody else's: a volume made
# from it starts that way. /var/lib/varlatch-runtime is prepared the same
# way for when a runtime volume is mounted (ADR-0076 Decision 2).
COPY --from=prep --chown=65532:65532 --chmod=0700 /out/data /var/lib/varlatch
COPY --from=prep --chown=65532:65532 --chmod=0700 /out/runtime /var/lib/varlatch-runtime
COPY --from=prep --chmod=0755 /out/conf /etc/varlatch
COPY --from=prep --chmod=0755 /out/keys /keys
# Varlatch's own code here is AGPL-3.0-or-later (launcher and varlatchd)
# and Apache-2.0 (varlatch); THIRD-PARTY-NOTICES.md lists everything else.
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later AND Apache-2.0" \
      org.opencontainers.image.source="https://github.com/varlatch/varlatch" \
      org.opencontainers.image.title="varlatchd" \
      org.opencontainers.image.version="${VERSION}"
# The root filesystem is read-only where the image runs as documented, so
# SQLite's temporary files go to the data directory. varlatchd does the same
# by itself when it finds no writable temporary directory
# (go/lib/storage/temp.go).
ENV PATH=/opt/varlatch:/usr/local/bin:/usr/bin:/bin \
    SQLITE_TMPDIR=/var/lib/varlatch \
    VARLATCH_IMAGE=varlatchd
USER 65532:65532
VOLUME ["/var/lib/varlatch"]
EXPOSE 8686
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/opt/varlatch/launcher", "health"]
ENTRYPOINT ["/opt/varlatch/launcher"]
CMD ["serve", "--config", "/etc/varlatch/varlatchd.conf"]
