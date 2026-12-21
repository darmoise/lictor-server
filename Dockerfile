# syntax=docker/dockerfile:1
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
LABEL org.opencontainers.image.source="https://github.com/darmoise/lictor-server"
ARG TARGETARCH
COPY --chmod=0755 dist/lictor-linux-${TARGETARCH} /lictor
COPY --chown=65532:65532 docker/data/ /data/
USER 65532:65532
ENV LICTOR_ADDR=0.0.0.0:8080 LICTOR_DB=/data/lictor.db
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD ["/lictor","healthcheck"]
ENTRYPOINT ["/lictor"]
CMD ["serve"]
