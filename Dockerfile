FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/authtrail ./cmd/authtrail

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/authtrail /usr/local/bin/authtrail
USER nonroot:nonroot
EXPOSE 8740
ENTRYPOINT ["/usr/local/bin/authtrail"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8740", "-allow-remote"]
