# syntax=docker/dockerfile:1
FROM amazonlinux:2023@sha256:3ccfbe800f864982b0a4e124a614b2382518cbd04b3c1cd35202bd46f392675b AS builder

ARG CONNECTEDHOMEIP_COMMIT=3bcdd56ba54fb88b2afb4bfef575014671df7aa7

RUN dnf install -y \
        clang \
        cmake \
        findutils \
        gcc \
        gcc-c++ \
        git \
        glib2-devel \
        gobject-introspection-devel \
        gzip \
        libffi-devel \
        make \
        ninja-build \
        openssl-devel \
        patch \
        pkgconf-pkg-config \
        python3.11 \
        python3.11-devel \
        python3.11-pip \
        python3.11-setuptools \
        python3.11-wheel \
        tar \
        unzip \
        which \
        xz \
    && dnf clean all \
    && ln -s /usr/bin/python3.11 /usr/local/bin/python3 \
    && ln -s /usr/bin/python3.11 /usr/local/bin/python \
    && ln -s /usr/bin/pip3.11 /usr/local/bin/pip

WORKDIR /src
RUN git clone --depth 1 --branch v1.6.1.0 --filter=blob:none https://github.com/project-chip/connectedhomeip.git \
    && cd connectedhomeip \
    && test "$(git rev-parse HEAD)" = "${CONNECTEDHOMEIP_COMMIT}" \
    && ./scripts/checkout_submodules.py --shallow --platform linux

WORKDIR /src/connectedhomeip
SHELL ["/bin/bash", "-c"]
RUN source scripts/activate.sh
RUN source scripts/activate.sh \
    && ./scripts/build/build_examples.py --target linux-x64-chip-cert build

RUN mkdir /artifacts \
    && install -m 0755 out/linux-x64-chip-cert/chip-cert /artifacts/chip-cert \
    && strip /artifacts/chip-cert \
    && install -m 0644 "$(readlink -f /usr/lib64/libcrypto.so.3)" /artifacts/libcrypto.so.3 \
    && install -m 0644 "$(readlink -f /usr/lib64/libssl.so.3)" /artifacts/libssl.so.3 \
    && LD_LIBRARY_PATH=/artifacts ldd /artifacts/chip-cert \
    && readelf -h /artifacts/chip-cert | grep -q 'Machine:.*Advanced Micro Devices X86-64' \
    && LD_LIBRARY_PATH=/artifacts /artifacts/chip-cert validate-att-cert \
        --paa credentials/test/attestation/Chip-Test-PAA-FFF1-Cert.pem \
        --pai credentials/test/attestation/Chip-Test-PAI-FFF1-8000-Cert.pem \
        --dac credentials/test/attestation/Chip-Test-DAC-FFF1-8000-0000-Cert.pem

FROM scratch
COPY --from=builder /artifacts/ /
