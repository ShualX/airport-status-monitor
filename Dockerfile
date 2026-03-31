FROM docker.m.daocloud.io/library/node:22-alpine

WORKDIR /app

RUN apk add --no-cache ca-certificates sing-box \
  && update-ca-certificates

COPY server.js ./
COPY public ./public

EXPOSE 3000

CMD ["node", "server.js"]
