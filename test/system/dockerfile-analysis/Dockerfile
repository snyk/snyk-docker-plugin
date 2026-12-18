FROM alpine:3.25.0

RUN apk add libssl nonexistent fixture

RUN apk remove foo

RUN echo "mock dockerfile"

USER bar

ENTRYPOINT [ "not", "-a", "--real", "dockerfile" ]
