# Drive sub-library

This library represents the OS dependent actions of sending security
commands to a supported device.

A path that names a UNIX socket connects to a TPer emulator instead, with
the TPer socket protocol of the [`tpersock`](tpersock) package. The
command-line tools thereby work against an emulator without real
hardware.

