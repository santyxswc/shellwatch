# @file Dockerfile
# @brief A system of Ubuntu 20.04 with the sudo of its release, which has CVE-2021-3156 (Baron Samedit), and the
#        public exploit for it. It is never run as a container: it is unpacked in a throwaway virtual machine.
# @author Santiago Caicedo
FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214 AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
# The exploit is not part of this repository: it comes from its author, at one version.
ADD --checksum=sha256:d46bb89d57b4bf722ad7ef873546c84c1b593082ae4a7e24abdfdced4836790e https://raw.githubusercontent.com/blasty/CVE-2021-3156/da68f7c1a2961595a3226b903f1fc180b8824255/hax.c /src/
ADD --checksum=sha256:768434994b575472f4ad6799c3cc9cffc35a87ed829068ff26825ee4d91a9fa2 https://raw.githubusercontent.com/blasty/CVE-2021-3156/da68f7c1a2961595a3226b903f1fc180b8824255/lib.c /src/
RUN mkdir -p /exploit/libnss_X \
	&& gcc -std=c99 -o /exploit/run /src/hax.c \
	&& gcc -fPIC -shared -o '/exploit/libnss_X/P0P_SH3LLZ_ .so.2' /src/lib.c

FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214
# The exploit depends on where things are in memory, and that on what sudo asks about users. An installed system
# asks systemd too, which the image of a container leaves out.
RUN --mount=type=tmpfs,target=/var/lib/apt/lists \
	apt-get update \
	&& apt-get install -y --no-install-recommends --allow-downgrades \
		sudo=1.8.31-1ubuntu1 \
		libc6=2.31-0ubuntu9 \
		libc-bin=2.31-0ubuntu9 \
		systemd=245.4-4ubuntu3 \
		systemd-sysv=245.4-4ubuntu3 \
		libsystemd0=245.4-4ubuntu3 \
		libnss-systemd=245.4-4ubuntu3 \
		libpam-systemd=245.4-4ubuntu3 \
	&& useradd --create-home --uid 1000 user
COPY --from=build --chown=1000:1000 /exploit/ /home/user/exploit/
