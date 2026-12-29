#pragma once
#include <stddef.h>
#include <stdint.h>

// Returns 32 for an Ed25519 seed, 48 for a P-384 scalar, or the RSA PKCS#1 DER length. Zero on error.
size_t kc_private_key_import(const uint8_t *file, size_t length, const char *passphrase,
                             uint8_t *output, size_t capacity);
