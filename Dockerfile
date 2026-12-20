FROM alpine:3.24 AS base
RUN apk add --no-cache 'nodejs-current~26' openssl
WORKDIR /app

FROM base AS builder

ARG UID=1000
COPY . .
RUN adduser -D -g '' builder -u ${UID}
RUN chown -R builder .

RUN apk add --no-cache git python3 npm make g++

USER builder
RUN npm install && npm run bowerdeps

FROM base AS app
COPY --from=builder /app/ /app/
COPY --from=builder /app/config/default.toml /etc/wildduck/www.toml
ENTRYPOINT ["node", "server.js"]
CMD ["--config=/etc/wildduck/www.toml"]
