# quantum.provably.fast's evaluator image: the Rust evaluator (qeval) built once, run with no
# network on one job read from standard input. Build from research/quantum:
#   docker build -f evaluator/Dockerfile -t quantum-eval:TAG .
ARG BASE_IMAGE=rust:1.89-slim-bookworm
FROM ${BASE_IMAGE} AS build
WORKDIR /src
COPY evaluator/Cargo.toml evaluator/Cargo.lock ./
COPY evaluator/units.json ./units.json
COPY evaluator/src ./src
RUN cargo build --release --locked && cargo test --release --locked

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 /opt/quantum
COPY --from=build /src/target/release/qeval /opt/quantum/qeval
COPY --from=build /src/units.json /opt/quantum/units.json
USER 10001:10001
ENV HOME=/tmp
WORKDIR /opt/quantum
ENTRYPOINT ["/opt/quantum/qeval"]
CMD ["job"]
