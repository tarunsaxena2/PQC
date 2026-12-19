# Frontend image: the landing page at "/" and the React app at "/app/", both served by nginx.
# nginx proxies /api/ to the backend (same origin, no CORS).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG VITE_API_URL=/api
ARG VITE_BASE=/app/
ENV VITE_API_URL=$VITE_API_URL VITE_BASE=$VITE_BASE VITE_USE_MOCK=0
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY website/ /usr/share/nginx/html/
COPY --from=build /app/dist /usr/share/nginx/html/app
EXPOSE 80
