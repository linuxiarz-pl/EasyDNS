# syntax=docker/dockerfile:1
# Multi-stage build; final image runs as an unprivileged user.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p dns-cli -p dns-tools \
 && mkdir -p /out \
 && cp target/release/easydns /out/ \
 && for t in ed eh ens etrace ednssec eptr ezone econf ebench ewhois edoh edot ediff; do cp target/release/$t /out/; done

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libcap2-bin && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /etc/easydns/data --shell /usr/sbin/nologin easydns \
 && mkdir -p /etc/easydns/zones.d /etc/easydns/keys.d /etc/easydns/data/zones/primary /etc/easydns/data/zones/secondary && chown -R easydns:easydns /etc/easydns/data
COPY --from=build /out/ /usr/local/bin/
COPY config/root.hints /etc/easydns/root.hints
RUN setcap cap_net_bind_service=+ep /usr/local/bin/easydns
USER easydns
VOLUME ["/etc/easydns/data"]
EXPOSE 53/udp 53/tcp 853/tcp
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/local/bin/ed", "@127.0.0.1", "+short", "+time=2", "+tries=1", "version.bind", "TXT", "CH"]
ENTRYPOINT ["/usr/local/bin/easydns"]
CMD ["run", "--config", "/etc/easydns/config.yaml"]
