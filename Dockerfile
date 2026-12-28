# The website and the hosted MCP server, with the sustc compiler next to them.
# Build from the repository root.

FROM rust:1-alpine AS compiler
WORKDIR /src/sustc
COPY sustc/Cargo.toml ./
COPY runtime/Cargo.toml /src/runtime/
COPY runtime/src/lib.rs /src/runtime/src/
COPY crates/sust-slh/Cargo.toml /src/crates/sust-slh/
COPY crates/sust-slh/src/lib.rs /src/crates/sust-slh/src/
COPY sustc/src ./src
# Built on its own, outside the workspace: sustc has no dependencies.
RUN printf '\n[workspace]\n' >> Cargo.toml && cargo build --release

FROM python:3.12-alpine AS editor
WORKDIR /src
COPY LICENSE .
COPY editors/vscode ./editors/vscode
RUN python editors/vscode/build.py

FROM node:22-alpine
WORKDIR /app
COPY js/package.json js/package-lock.json ./
RUN npm ci --omit=dev
COPY js/server.js js/sdk.js js/keys.js js/keys-offline.js js/meter.js ./
COPY js/public ./public
COPY --from=editor /src/editors/vscode/dist/*.vsix ./public/downloads/
COPY examples ./public/examples
COPY proofs/Sust/*.lean /proofs/Sust/
COPY --from=compiler /src/sustc/target/release/sustc ./bin/sustc
ENV PORT=8080
EXPOSE 8080
USER node
CMD ["node", "server.js"]
