FROM alpine:latest

RUN apk add --no-cache curl tar bash ca-certificates

ENV PORT=7860
ENV UUID=d342d11e-d424-4583-b36e-524ab1f0afa4
ENV WSPATH=/aether

WORKDIR /app

RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then SB_ARCH="amd64"; else SB_ARCH="arm64"; fi && \
    curl -Lo sing-box.tar.gz "https://github.com/SagerNet/sing-box/releases/download/v1.9.0/sing-box-1.9.0-linux-${SB_ARCH}.tar.gz" && \
    tar -xzf sing-box.tar.gz --strip-components=1 && \
    chmod +x sing-box && \
    rm -f sing-box.tar.gz

COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

USER 1000
EXPOSE 7860

ENTRYPOINT ["/app/entrypoint.sh"]
