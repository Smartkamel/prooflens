FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm ci && npm run build
ENTRYPOINT ["node", "dist/cli.js", "mcp"]
