# The website and the hosted MCP server, with the sustc compiler next to them.
# Build from the repository root.

FROM rust:1-alpine AS compiler
WORKDIR /src/sustc
COPY sustc/Cargo.toml ./
COPY sustc/src ./src
# Built on its own, outside the workspace: sustc has no dependencies.
RUN printf '\n[workspace]\n' >> Cargo.toml && cargo build --release

FROM node:22-alpine
WORKDIR /app
COPY js/package.json js/package-lock.json ./
RUN npm ci --omit=dev
COPY js/server.js js/sdk.js js/meter.js ./
COPY js/public ./public
COPY examples ./public/examples
COPY proofs/Sust/*.lean /proofs/Sust/
COPY --from=compiler /src/sustc/target/release/sustc ./bin/sustc
ENV PORT=8080
EXPOSE 8080
USER node
CMD ["node", "server.js"]
