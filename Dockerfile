FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/crabbyauth /crabbyauth
EXPOSE 8080
ENTRYPOINT ["/crabbyauth"]
CMD ["serve", "/etc/crabbyauth/config.yaml"]
