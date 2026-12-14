FROM alpine:3.23
RUN addgroup -S app && adduser -S app -G app
USER app
HEALTHCHECK CMD test -d /tmp
CMD ["/bin/true"]
