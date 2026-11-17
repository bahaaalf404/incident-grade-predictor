# Step 1: build the pages with Node.js 26 (the current long-term-support release).
FROM node:26-alpine AS build
WORKDIR /web
COPY package.json package-lock.json* ./
# "npm ci" needs package-lock.json. Until that file exists, fall back to "npm install".
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY . .
RUN npm run build

# Step 2: serve the finished pages with nginx and pass /api on to the API.
FROM nginx:1.31-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist /usr/share/nginx/html
EXPOSE 80
