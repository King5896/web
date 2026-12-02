FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
RUN mkdir -p data
EXPOSE 8787
CMD ["node", "server.js"]
