FROM node:20-alpine
WORKDIR /app
COPY package.json .
RUN npm install --omit=dev --no-audit --no-fund && mkdir -p /app/docs && echo welcome > /app/docs/readme.txt
COPY index.js .
EXPOSE 8000
CMD ["node", "index.js"]
