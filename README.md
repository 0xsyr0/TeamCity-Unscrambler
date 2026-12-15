# TeamCity Unscrambler

A lightweight Python implementation of the TeamCity unscrambler for legacy secure values stored in TeamCity configuration files.

## Features

- Supports legacy TeamCity `zxx` secure values.
- Accepts individual values and local configuration files.
- Supports multiple inputs in a single invocation.
- Performs Triple DES (3DES) decryption and PKCS#7 padding validation.
- Reports individual decryption errors without terminating the entire batch.

## Requirements

- Python 3
- PyCryptodome

## Technical background

Legacy TeamCity secure values use a reversible encryption scheme. This implementation handles the legacy format rather than newer or differently configured encryption schemes.

The utility outputs successfully decrypted values in plaintext. Treat its output as sensitive credential material and avoid committing it to source control or retaining it in shared logs.

## Credits

- [0xE2/teamcity-unscrambler](https://github.com/0xE2/teamcity-unscrambler) — upstream implementation and inspiration.
