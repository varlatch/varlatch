#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

mkdir state
swtpm socket --tpm2 --tpmstate dir=/vm/state --ctrl type=unixio,path=/vm/control --daemon
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd
timeout 400 qemu-system-x86_64 \
  -machine q35,accel=tcg -cpu max -smbios "type=1,product=Varlatch swtpm test" -m 1536 -smp 2 \
  -drive if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,unit=1,format=raw,file=vars.fd \
  -chardev socket,id=ctrl,path=/vm/control -tpmdev emulator,id=tpm0,chardev=ctrl \
  -device tpm-tis,tpmdev=tpm0 \
  -drive if=virtio,format=raw,file=guest.img \
  -kernel kernel -initrd initrd \
  -append 'root=/dev/vda rw console=ttyS0 quiet systemd.unit=swtpm-test.service panic=1' \
  -display none -serial stdio -monitor none -nic none -no-reboot | tee console
grep -q '^SWTPM PASS' console
