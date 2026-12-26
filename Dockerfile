FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w" -o /app .
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /app /app
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
COPY third_party/ /licenses/third_party/
USER 10001:10001
EXPOSE 9001
ENTRYPOINT ["/app"]
