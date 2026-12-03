# Minimal sinkhole image: Python plus the tools the log program shells out to.
# The program itself is mounted at run time. Build this instead of pulling
# nicolaka/netshoot when you want a small image:
#   docker build -f docker/sinkhole.Dockerfile -t virgil-gate-sinkhole .
#   docker image inspect virgil-gate-sinkhole --format '{{.Id}}'
# Pass that sha256 id as --sinkhole-image. CI does this.
FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
RUN apk add --no-cache iptables ip6tables iproute2
