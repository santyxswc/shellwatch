# @file Dockerfile
# @brief Image of the lab: the programs the techniques of the corpus use, so that the corpus can be run inside
#        a container while the sensor watches from the host.
# @author Santiago Caicedo
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# The base image is pinned and the packages are not, on purpose: the lab wants shells and interpreters as a
# distribution ships them today, and nothing built from this image is ever released.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		bash \
		busybox \
		gawk \
		gcc \
		gdb \
		inetutils-telnet \
		libc6-dev \
		ncat \
		netcat-openbsd \
		nodejs \
		perl \
		php-cli \
		python3 \
		ruby \
		socat \
		systemd \
		zsh \
	&& apt-get clean \
	&& rm -rf /var/lib/apt/lists/*
