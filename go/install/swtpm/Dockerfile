# SPDX-License-Identifier: Apache-2.0
# A Debian 13 guest and an unprivileged QEMU process. No host
# devices, KVM or network required at run time.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS base
ENV DEBIAN_FRONTEND=noninteractive

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS guest
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    linux-image-amd64 initramfs-tools systemd-sysv libtss2-esys-3.0.2-0t64 libtss2-tcti-device0t64 libtss2-rc0t64 tpm2-tools \
    && : > /etc/machine-id
COPY swtpm-test.service /etc/systemd/system/
COPY probe varlatchd varlatch /usr/local/bin/
COPY varlatchd.service /usr/local/share/

FROM base AS tools
RUN apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    qemu-system-x86 ovmf swtpm e2fsprogs

# Only this last stage runs without the build cache. The writable disk,
# TPM state and console disappear with the tmpfs, even on failure.
FROM tools AS test
COPY boot.sh /boot.sh
RUN --network=none --mount=type=bind,from=guest,target=/guest --mount=type=tmpfs,target=/vm \
    cd /vm && cp /guest/boot/vmlinuz-* kernel && cp /guest/boot/initrd.img-* initrd \
    && mke2fs -q -t ext4 -d /guest -F guest.img 2G && chown nobody guest.img /vm \
    && setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs bash /boot.sh
