# The P-256 evaluator: pinned Scarb and Starknet Foundry, this season's baseline (../baseline, a
# whole Scarb workspace) and every Scarb dependency, so a job runs with no network. The reference
# signs and verifies in plain Python, so the image installs no Python package.
# Build from research/p256:  docker build -f evaluator/Dockerfile .
# Build arguments avoid the names SCARB and SNFORGE: snforge reads SCARB as the path to scarb.
# Everything up to the toolchain is the SLH-DSA evaluator's, OZ_COMMIT included though nothing here
# uses it, so the evaluator host's cached layers serve both images.
FROM python:3.12-slim-bookworm@sha256:34386ef0cb081344d7ec1c103ba398e6e9f64e9ab3a1509accc92a4e24a07258

ARG SCARB_VERSION=2.18.0
ARG SCARB_TGZ_SHA256=8e80c4017fed8047569247431fb52238f4c87e34808dfb4f475ed14bf0e9ad39
ARG FOUNDRY_VERSION=0.59.0
ARG FOUNDRY_TGZ_SHA256=cd0377defe199e397686e0803334d30138067988d594a079c20f8a3c621abbd4
ARG USC_VERSION=2.9.1
ARG USC_TGZ_SHA256=ce3e7b83e58f99f91a751d15f1a3229babe4fc5aa54e8fe6f3b01abbd4b8e1b8
ARG OZ_COMMIT=bece5c07eeea5784e570c01108ec000d2d04ae40

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && apt-get clean

RUN set -eux; cd /tmp; \
    curl -fsSLo scarb.tgz "https://github.com/software-mansion/scarb/releases/download/v${SCARB_VERSION}/scarb-v${SCARB_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; \
    echo "${SCARB_TGZ_SHA256}  scarb.tgz" | sha256sum -c -; \
    tar -xzf scarb.tgz -C /opt; \
    ln -s "/opt/scarb-v${SCARB_VERSION}-x86_64-unknown-linux-gnu/bin/scarb" /usr/local/bin/scarb; \
    curl -fsSLo foundry.tgz "https://github.com/foundry-rs/starknet-foundry/releases/download/v${FOUNDRY_VERSION}/starknet-foundry-v${FOUNDRY_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; \
    echo "${FOUNDRY_TGZ_SHA256}  foundry.tgz" | sha256sum -c -; \
    tar -xzf foundry.tgz -C /opt; \
    ln -s "/opt/starknet-foundry-v${FOUNDRY_VERSION}-x86_64-unknown-linux-gnu/bin/snforge" /usr/local/bin/snforge; \
    curl -fsSLo usc.tgz "https://github.com/software-mansion/universal-sierra-compiler/releases/download/v${USC_VERSION}/universal-sierra-compiler-v${USC_VERSION}-x86_64-unknown-linux-gnu.tar.gz"; \
    echo "${USC_TGZ_SHA256}  usc.tgz" | sha256sum -c -; \
    tar -xzf usc.tgz -C /opt; \
    ln -s "/opt/universal-sierra-compiler-v${USC_VERSION}-x86_64-unknown-linux-gnu/bin/universal-sierra-compiler" /usr/local/bin/universal-sierra-compiler

COPY baseline /opt/p256/baseline
COPY evaluator/p256_eval /opt/p256/evaluator/p256_eval
COPY evaluator/tests/data /opt/p256/evaluator/tests/data

ENV SCARB_CACHE=/opt/p256/scarb-cache HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/p256/evaluator
RUN python3 -m p256_eval.warm --baseline /opt/p256/baseline --work /tmp/warm \
 && chmod -R a+rX /opt/p256

ENV SCARB_OFFLINE=true P256_CACHE_SEED=/opt/p256/scarb-cache SCARB_CACHE=/tmp/scarb-cache
USER 10001:10001
