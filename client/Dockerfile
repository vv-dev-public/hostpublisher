FROM scratch
COPY ca.crt /etc/ssl/certs/ca-certificates.crt
COPY app /hp
USER 1000:1000
ENTRYPOINT ["/hp"]
