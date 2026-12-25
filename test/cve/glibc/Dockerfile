# @file Dockerfile
# @brief A system of Ubuntu 22.04 with a glibc from before October 2023, which has CVE-2023-4911 (Looney Tunables),
#        and the public exploit for it. It is never run as a container: it is unpacked in a throwaway virtual machine.
# @author Santiago Caicedo
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS vulnerable
# The version left the archive when the next one came. The snapshots of Ubuntu have the archive of any day.
RUN --mount=type=tmpfs,target=/var/lib/apt/lists \
	apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates \
	&& sed -i 's#http://[a-z.]*ubuntu.com/ubuntu/*#http://snapshot.ubuntu.com/ubuntu/20230915T000000Z/#' /etc/apt/sources.list \
	&& apt-get -o Acquire::Check-Valid-Until=false update \
	&& apt-get install -y --no-install-recommends --allow-downgrades libc6=2.35-0ubuntu3.3 libc-bin=2.35-0ubuntu3.3 \
	&& useradd --create-home --uid 1000 user

FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS build
RUN apt-get update && apt-get install -y --no-install-recommends binutils gcc libc6-dev python3-minimal
# The exploit is not part of this repository: it comes from its author, at one version.
ADD --checksum=sha256:c6ae9349b4e83b8d30c857e7203b19995d7b8b589be5413264df7b8436293086 https://raw.githubusercontent.com/leesh3288/CVE-2023-4911/acf0d3a8bd4c437475a7c4c83f5790e53e8103cb/exp.c /src/
COPY --from=vulnerable /lib/x86_64-linux-gnu/libc.so.6 /src/original
COPY library.py shell.S /src/
RUN mkdir /exploit && gcc -o /exploit/run /src/exp.c && cd /src && python3 library.py original /exploit/libc.so.6

FROM vulnerable
COPY --from=build --chown=1000:1000 /exploit/ /home/user/exploit/
