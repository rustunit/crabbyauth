# cargo-chef: dependencies build in their own layer, so a code change only
# recompiles crabbyauth (the CI layer cache keeps that layer between runs).
FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/crabbyauth /crabbyauth
EXPOSE 8080
ENTRYPOINT ["/crabbyauth"]
CMD ["serve", "/etc/crabbyauth/config.yaml"]
