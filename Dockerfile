# Una imagen por microservicio a partir del mismo monorepo: el build-arg APP elige cuál (users|products|orders).
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM deps AS build
COPY tsconfig.json tsconfig.build.json nest-cli.json ./
COPY libs ./libs
COPY apps ./apps
ARG APP
RUN npx nest build ${APP}

# Imagen de pruebas e2e (docker compose --profile test run --rm tests)
FROM deps AS test
COPY . .
USER node
CMD ["npm", "run", "test:e2e"]

# Imagen de ejecución: sin dependencias de desarrollo y sin root
FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force
ARG APP
ENV APP=${APP}
COPY --from=build /app/dist ./dist
USER node
CMD ["sh", "-c", "node dist/apps/${APP}/src/main.js"]
