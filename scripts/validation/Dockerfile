ARG RUST_IMAGE=rust:1.85.1-bookworm
ARG DISTRO_IMAGE=ubuntu:24.04
FROM ${RUST_IMAGE} AS toolchain

FROM ${DISTRO_IMAGE}
RUN . /etc/os-release; \
    case "$ID" in \
      ubuntu|debian) \
        apt-get update && \
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          gcc libc6-dev net-tools iproute2 python3 gawk diffutils util-linux \
          ca-certificates strace && \
        rm -rf /var/lib/apt/lists/* ;; \
      fedora) \
        dnf install -y gcc glibc-devel net-tools iproute python3 gawk diffutils \
          util-linux ca-certificates strace && dnf clean all ;; \
      arch) \
        pacman -Syu --noconfirm --needed gcc net-tools iproute2 python gawk \
          diffutils util-linux ca-certificates strace && \
        pacman -Scc --noconfirm ;; \
      *) exit 1 ;; \
    esac
COPY --from=toolchain /usr/local/cargo /usr/local/cargo
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
ENV PATH="/usr/local/cargo/bin:${PATH}" \
    CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    RUSTUP_TOOLCHAIN=1.85.1 \
    CARGO_TARGET_DIR=/work/target \
    LC_ALL=C
WORKDIR /src
CMD ["sleep", "infinity"]
