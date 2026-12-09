FROM node:22-alpine

WORKDIR /app

COPY package.json ./
COPY core ./core
COPY packages ./packages

USER node

ENTRYPOINT ["node", "packages/mcp-server/src/index.mjs"]
