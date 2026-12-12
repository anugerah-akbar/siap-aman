FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY server.js programs.json ./
COPY public ./public
ENV NODE_ENV=production
ENV DATA_DIR=/data
EXPOSE 3000
HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT:-3000}/health || exit 1
CMD ["node", "server.js"]
