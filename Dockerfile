# Build multi-stage — spec/02-arquitectura.md, "Empaquetado: Docker es el
# único método soportado". CGO_ENABLED=0 porque el driver SQLite es puro Go
# (modernc.org/sqlite, sin CGO) y porque la imagen final no tiene libc con
# la que enlazar un binario CGO — ver esa misma nota en el spec.
FROM golang:alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /tjscan ./cmd/tjscan

# distroless/static: sin shell, sin curl/wget, sin nada más que el binario
# y sus certificados TLS de raíz — por eso HEALTHCHECK no puede ser un
# one-liner de shell (ver internal/cli/healthcheck.go, `tjscan healthcheck`
# es un subcomando más de la propia CLI justamente por esto).
FROM gcr.io/distroless/static
COPY --from=build /tjscan /tjscan
VOLUME /data
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s CMD ["/tjscan", "healthcheck"]
ENTRYPOINT ["/tjscan", "serve", "--db", "/data/tjscan.db"]
