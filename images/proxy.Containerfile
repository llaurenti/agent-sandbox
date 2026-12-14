FROM alpine:3.21

RUN apk add --no-cache squid

USER squid
EXPOSE 3128
ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]
