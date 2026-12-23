# @file Dockerfile
# @brief Builder image: the one toolchain that compiles and formats the kernel programs. Both the base image
#        and the LLVM packages are pinned, so the BPF object committed to the repository can be rebuilt bit
#        for bit on any machine and in CI.
# @author Santiago Caicedo
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50

# Pinned on purpose: if Debian replaces this version the build fails loudly instead of silently changing the
# compiler that produces the kernel object.
ARG LLVM_PKG=1:19.1.7-3+b1

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		clang-19=${LLVM_PKG} \
		llvm-19=${LLVM_PKG} \
		clang-format-19=${LLVM_PKG} \
	&& apt-get clean \
	&& ln -s /usr/bin/clang-19 /usr/local/bin/clang \
	&& ln -s /usr/bin/llvm-strip-19 /usr/local/bin/llvm-strip \
	&& ln -s /usr/bin/clang-format-19 /usr/local/bin/clang-format

ENV GOTOOLCHAIN=local
