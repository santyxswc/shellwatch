# @file Dockerfile
# @brief The image of the sensor: its program, the licenses of what is in it, and nothing else.
# @author Santiago Caicedo
#
# The program is not built here. It is the one of `make build`, the same file that the archive and the
# packages of a release hold, so that the image runs what was tested. It has no C library and needs no file
# of a system, so the image starts from nothing: there is no shell in it, and no package to keep up to date.
#
# Build it with `make image`, from the top of the repository.
FROM scratch

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="shellwatch" \
      org.opencontainers.image.description="Sensor for reverse shells and privilege escalation, built on eBPF" \
      org.opencontainers.image.source="https://github.com/santyxswc/shellwatch" \
      org.opencontainers.image.documentation="https://github.com/santyxswc/shellwatch/blob/main/docs/kubernetes.md" \
      org.opencontainers.image.licenses="Apache-2.0 AND (GPL-2.0-only OR BSD-2-Clause)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --chmod=0755 bin/shellwatch /shellwatch
# The kernel programs are inside the binary, and their licenses go where it goes.
COPY --chmod=0644 LICENSE bpf/LICENSE.GPL-2.0 bpf/LICENSE.BSD-2-Clause /licenses/

# Nobody in particular. This is enough to replay a recording. To watch a machine the sensor has to start as
# root with a few capabilities, which whoever runs the container asks for: see packaging/kubernetes.
USER 65532:65532

ENTRYPOINT ["/shellwatch"]
