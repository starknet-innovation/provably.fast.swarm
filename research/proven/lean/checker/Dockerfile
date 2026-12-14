# The Lean receipt checker for starks.provably.fast (docs/LEAN_CHECK.md, "The checker (check.py,
# version 2)"): the pinned toolchain, the pinned package built with Mathlib's cache, and the
# toolchain's own leanchecker (the former lean4checker, built into Lean since v4.28.0). Built once
# per contract with build.sh; a job runs check.py in a fresh container with no network.
#
# Everything here is installed as root and stays root-owned. check.py runs as root and builds the
# submitted file as leanbuild, who can write only the package's build directory, then reads the
# result as leancheck, who can write nothing. This file is the one place their ids are set (10002 and
# 10003); check.py looks the users up by name. Lean reads only root-owned files after the build: the
# toolchain, the packages, and the copy of MCAChallenge's build in /opt/lean/pinned.
#
# The first image built from this file, lean-checker:v4 (8 December 2026), failed its self-test: the
# packages were neither readable by the build user nor trusted by its git. lean-checker:v5 is the
# build with that fixed; docs/LEAN_CHECK.md says what its self-test must show first.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git build-essential python3 \
 && apt-get clean && find /var/lib/apt/lists -type f -delete
RUN groupadd -g 10002 leanbuild && useradd -u 10002 -g 10002 -M -d /nonexistent -s /usr/sbin/nologin leanbuild \
 && groupadd -g 10003 leancheck && useradd -u 10003 -g 10003 -M -d /nonexistent -s /usr/sbin/nologin leancheck
ENV HOME=/root ELAN_HOME=/opt/lean/elan PATH=/opt/lean/elan/bin:$PATH
# elan v4.5.0 (30 November 2026): the release asset for this machine, checked against the SHA-256
# GitHub lists for it. Any other architecture stops the build.
RUN mkdir -p /opt/lean /tmp/elan && cd /tmp/elan \
 && case "$(uname -m)" in \
      x86_64) arch=x86_64 sum=797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4;; \
      aarch64) arch=aarch64 sum=bcbd317af7c5b6a14c55cbaa601045f4bd2513ec36ae38cc0764bd894e270695;; \
      *) echo "no pinned elan for $(uname -m)" >&2; exit 1;; \
    esac \
 && curl -sSfL -o elan.tar.gz "https://github.com/leanprover/elan/releases/download/v4.5.0/elan-$arch-unknown-linux-gnu.tar.gz" \
 && echo "$sum  elan.tar.gz" | sha256sum -c - \
 && tar -xzf elan.tar.gz && ./elan-init -y --no-modify-path --default-toolchain none \
 && cd / && find /tmp/elan -delete
COPY pkg /opt/lean/pkg
WORKDIR /opt/lean/pkg
# The toolchain the package pins, then every dependency's oleans from Mathlib's cache, then the
# challenge module (what a solution imports) built from source where the cache has nothing. The
# cache unpacks files only root may read, and release archives keep their builder's uid (1001), so in
# this same layer the packages become root's and readable by all: the build and the reader run as
# other users, and check.py refuses a pinned file that root does not own.
RUN elan toolchain install "$(cat lean-toolchain)" && lake exe cache get && lake build MCAChallenge \
 && chown -hR root:root .lake/packages && chmod -R a+rX,go-w .lake/packages
# The packages are read-only for the build user, so a module a submission imports must be built now.
# Then the build stops unless every package file is root's, readable by all and writable by root
# alone, and every directory can be entered by all.
RUN lake build ArkLib \
 && test -z "$(find .lake/packages \( ! -user root -o ! -group root \
      -o \( ! -type l \( -perm /022 -o ! -perm -444 \) \) -o \( -type d ! -perm -111 \) \) -print -quit)"
RUN lake env which leanchecker
# MCAChallenge's build, kept apart from the build directory the build user writes; then that
# directory, and only it, goes to the build user. /opt/lean/job holds each job's checker-owned files.
# Lake asks git for each package's URL; as the build user git refuses a repository root owns unless
# the system configuration trusts it, and Lake then tries to delete and clone the package again. Each
# package directory is trusted by its own path, never with "*".
RUN mkdir -p /opt/lean/pinned/lib && cp -a .lake/build/lib/lean /opt/lean/pinned/lib/lean \
 && for d in /opt/lean/pkg/.lake/packages/*/; do git config --system --add safe.directory "${d%/}"; done \
 && chown -R 10002:10002 .lake/build \
 && install -d -m 0711 /opt/lean/job \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
COPY check.py /opt/lean/check.py
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "-I", "/opt/lean/check.py"]
