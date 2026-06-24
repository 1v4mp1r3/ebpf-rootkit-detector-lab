FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN go test ./... && go build -ldflags="-s -w" -o /out/rootwatch ./cmd/rootwatch

FROM alpine:3.22
RUN adduser -D -H rootwatch
USER rootwatch
COPY --from=build /out/rootwatch /usr/local/bin/rootwatch
ENTRYPOINT ["rootwatch"]

