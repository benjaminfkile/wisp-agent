# Multi-stage build producing a small static wisp-agent binary. Hosts can run the
# agent as a bare binary or this container alongside their wisp instance.

FROM golang:1.22 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /wisp-agent ./cmd/wisp-agent

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /wisp-agent /wisp-agent
ENTRYPOINT ["/wisp-agent"]
