# The ML-DSA-87 evaluator: pinned Scarb and Starknet Foundry, OpenZeppelin's cairo-pq-verifiers with
# this season's baseline on top (../baseline), dilithium-py and every Scarb dependency, so a job runs
# with no network. Build from research/mldsa87:  docker build -f evaluator/Dockerfile .
# Build arguments avoid the names SCARB and SNFORGE: snforge reads SCARB as the path to scarb.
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

RUN set -eux; \
    git clone -q https://github.com/OpenZeppelin/cairo-pq-verifiers /tmp/oz; \
    mkdir -p /opt/mldsa87/baseline; \
    git -C /tmp/oz archive "${OZ_COMMIT}" | tar -x -C /opt/mldsa87/baseline

COPY baseline /opt/mldsa87/baseline
COPY evaluator/requirements.txt /opt/mldsa87/requirements.txt
RUN pip install --no-cache-dir --no-deps --only-binary :all: --require-hashes -r /opt/mldsa87/requirements.txt

COPY evaluator/mldsa87_eval /opt/mldsa87/evaluator/mldsa87_eval
COPY evaluator/tests/data /opt/mldsa87/evaluator/tests/data

ENV SCARB_CACHE=/opt/mldsa87/scarb-cache HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/mldsa87/evaluator
RUN python3 -m mldsa87_eval.warm --baseline /opt/mldsa87/baseline --work /tmp/warm \
 && python3 -m mldsa87_eval.selfcheck \
 && chmod -R a+rX /opt/mldsa87

ENV SCARB_OFFLINE=true MLDSA87_CACHE_SEED=/opt/mldsa87/scarb-cache SCARB_CACHE=/tmp/scarb-cache
USER 10001:10001
