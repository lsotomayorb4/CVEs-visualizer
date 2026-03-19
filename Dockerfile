# Build stage
FROM node:20-slim AS builder

RUN corepack enable && corepack prepare pnpm@latest --activate

WORKDIR /app

# Copy package files
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* ./
COPY shared/package.json shared/
COPY server/package.json server/
COPY client/package.json client/
COPY tsconfig.base.json ./

# Install dependencies
RUN pnpm install --frozen-lockfile || pnpm install

# Copy source
COPY shared/ shared/
COPY server/ server/
COPY client/ client/

# Build
RUN pnpm build

# Runtime stage
FROM node:20-slim AS runtime

RUN corepack enable && corepack prepare pnpm@latest --activate

WORKDIR /app

# Copy built files
COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/shared/package.json shared/
COPY --from=builder /app/shared/dist/ shared/dist/
COPY --from=builder /app/server/package.json server/
COPY --from=builder /app/server/dist/ server/dist/
COPY --from=builder /app/client/dist/ client/dist/
COPY --from=builder /app/node_modules/ node_modules/
COPY --from=builder /app/shared/node_modules/ shared/node_modules/
COPY --from=builder /app/server/node_modules/ server/node_modules/

# Create data directory
RUN mkdir -p /app/data

ENV NODE_ENV=production
ENV PORT=3001
ENV DB_PATH=/app/data/threat-intel.db

EXPOSE 3001

CMD ["node", "server/dist/index.js"]
