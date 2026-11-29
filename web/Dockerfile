FROM node:24.22.3-alpine
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ENV API_URL=http://api:8000
EXPOSE 5173
CMD ["npm", "run", "dev"]
