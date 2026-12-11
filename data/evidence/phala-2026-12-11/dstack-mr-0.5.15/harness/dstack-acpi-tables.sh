#!/bin/sh
# Runs dstack-acpi-tables from the official dstack-verifier image (QEMU_REV dbcec07c, same as dstack v0.5.15's verifier builder).
exec docker run --rm -i -e QEMU_ACPI_COMPAT_VER -v /tmp/api-obs-dl/img:/tmp/api-obs-dl/img:ro \
  --entrypoint /usr/local/bin/dstack-acpi-tables \
  dstacktee/dstack-verifier@sha256:06a20b777e59196c7f54b0cd02ffe567df6d05ae39a0b2fea9cb0642fb23c1fd "$@"
