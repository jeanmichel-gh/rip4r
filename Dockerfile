# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of RIP4R.
# SPDX-License-Identifier: BSD-2-Clause

# rip4r in a container: rip4rd, rip4r-cli and rip4r-sim, and Ruby for
# the one-line API clients routescope runs here.
#
#   docker build -t rip4r:latest .
#   docker run --rm --network container:NODE --cap-add NET_ADMIN --cap-add NET_RAW \
#     -v $PWD/rip4rd.yml:/etc/rip4r/rip4rd.yml rip4r
#   docker run --rm --entrypoint rip4r-sim --cap-add NET_RAW \
#     -v $PWD/sim.yml:/etc/rip4r/sim.yml rip4r -f /etc/rip4r/sim.yml
#
# rip4rd runs in the network namespace of the router it routes for
# (routescope docs/design/rip.md, "The labs"). It sends and receives on
# UDP port 520, one socket per interface, and writes its routes through
# netlink, so it needs CAP_NET_ADMIN, granted at run time; root in the
# container binds the port.
#
# The capture helper, rip4r-capture, is the capture target:
#
#   docker build --target capture -t rip4r-capture:latest .
#   docker run --rm --network container:NODE --cap-add NET_RAW rip4r-capture capture -i eth1

ARG RUBY_VERSION=4.0
FROM ruby:${RUBY_VERSION}-slim AS base

LABEL org.opencontainers.image.title="rip4r" \
      org.opencontainers.image.description="RIP in Ruby: a router and an injector, for routing labs and protocol tests" \
      org.opencontainers.image.source="https://github.com/jeanmichel-gh/rip4r" \
      org.opencontainers.image.licenses="BSD-2-Clause"

WORKDIR /app
COPY rip4r.rb rip4r.gemspec LICENSE.txt README.md ./
COPY rip/ rip/
COPY exe/ exe/
COPY docs/ docs/
ENV PATH=/app/exe:$PATH \
    RUBYLIB=/app \
    RUBYOPT=--disable-did_you_mean

# ---- tests: docker build --target test .
# The unit tier, as CI runs it, so an image that builds is one whose
# library passes.
FROM base AS test
RUN gem install --no-document test-unit
COPY test/ test/
RUN ruby test/run_unit.rb && ruby --enable-frozen-string-literal test/run_unit.rb

# ---- capture
# routescope's packet pane runs it as IMAGE capture -i IFACE, in the
# router's network namespace (rip/capture.rb). Before runtime, so a
# build with no --target still ends at rip4rd.
FROM base AS capture
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["rip4r"]
CMD ["capture", "-i", "eth0"]

# ---- runtime
# iproute2 to look at the routes (ip route show proto 189) and tcpdump
# at the wire; ping for a lab's scenarios.
FROM base AS runtime
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 tcpdump iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/rip4r
ENTRYPOINT ["rip4rd"]
CMD ["-f", "/etc/rip4r/rip4rd.yml"]
