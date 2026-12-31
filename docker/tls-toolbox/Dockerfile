FROM alpine/k8s:1.34.13
RUN apk add --no-cache openssl \
 && openssl version   # fail the build loudly if the CLI still isn't on PATH
