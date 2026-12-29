#include "CRSAImport.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <string.h>

// Internal entry point in the pinned CSSH2 revision. Keep this declaration in
// sync with Vendor/libssh2/src/bcrypt_pbkdf.c when updating the dependency.
extern int _libssh2_bcrypt_pbkdf(const char *, size_t, const uint8_t *, size_t,
                                 uint8_t *, size_t, unsigned int);

typedef struct { uint8_t *ptr; size_t len; } bytes;

static int number(bytes *src, uint32_t *value) {
    if (src->len < 4) return 0;
    const uint8_t *p = src->ptr;
    *value = ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
    src->ptr += 4;
    src->len -= 4;
    return 1;
}

static int field(bytes *src, bytes *out) {
    uint32_t length;
    if (!number(src, &length) || length > src->len) return 0;
    *out = (bytes){src->ptr, length};
    src->ptr += length;
    src->len -= length;
    return 1;
}

static int matches(bytes b, const char *s) {
    return b.len == strlen(s) && memcmp(b.ptr, s, b.len) == 0;
}

static int decrypt_key(bytes data, bytes options, const char *password) {
    uint32_t rounds;
    bytes salt;
    if (!field(&options, &salt) || !number(&options, &rounds) || options.len ||
        !salt.len || salt.len > 64 || !rounds || rounds > 1024 || !*password ||
        data.len % 16 != 0) return 0;

    uint8_t key_iv[48] = {0};
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int count, final;
    int ok = ctx && _libssh2_bcrypt_pbkdf(password, strlen(password), salt.ptr,
        salt.len, key_iv, sizeof(key_iv), rounds) == 0 &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key_iv, key_iv + 32) == 1 &&
        EVP_DecryptUpdate(ctx, data.ptr, &count, data.ptr, (int)data.len) == 1 &&
        count == (int)data.len && EVP_DecryptFinal_ex(ctx, data.ptr + count, &final) == 1 &&
        final == 0;
    OPENSSL_cleanse(key_iv, sizeof(key_iv));
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// PROTOCOL.key stores n, e, d, iqmp, p, q. Ask the OpenSSL provider to
// supply the missing CRT parameters, then check the original coefficient.
static EVP_PKEY *rsa_from_parts(const bytes parts[6]) {
    const char *names[] = {OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E,
        OSSL_PKEY_PARAM_RSA_D, NULL, OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2};
    BIGNUM *values[6] = {0}, *coefficient = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    if (!ctx || !builder) goto end;
    for (int i = 0; i < 6; ++i) {
        values[i] = BN_secure_new();
        if (!values[i] || !BN_bin2bn(parts[i].ptr, (int)parts[i].len, values[i]) ||
            (names[i] && !OSSL_PARAM_BLD_push_BN(builder, names[i], values[i]))) goto end;
    }
    if (!OSSL_PARAM_BLD_push_int(builder, OSSL_PKEY_PARAM_RSA_DERIVE_FROM_PQ, 1) ||
        !(params = OSSL_PARAM_BLD_to_param(builder)) || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) <= 0 ||
        !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, &coefficient) ||
        BN_cmp(coefficient, values[3]) != 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
end:
    for (int i = 0; i < 6; ++i) BN_clear_free(values[i]);
    BN_clear_free(coefficient);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int equal(bytes a, bytes b) {
    return a.len == b.len && memcmp(a.ptr, b.ptr, a.len) == 0;
}

static int positive(bytes b, size_t limit) {
    return b.len && b.len <= limit && b.ptr[0] < 128 &&
           (b.ptr[0] || (b.len > 1 && b.ptr[1] >= 128));
}

static EVP_PKEY *openssh_material(bytes pub, bytes *body) {
    bytes type, inner, first, second, secret, point;
    if (!field(&pub, &type) || !field(body, &inner) || !equal(type, inner) ||
        !field(&pub, &first)) return NULL;
    if (matches(type, "ssh-ed25519")) {
        if (pub.len || first.len != 32 || !field(body, &point) || !equal(first, point) ||
            !field(body, &secret) || secret.len != 64 || memcmp(first.ptr, secret.ptr + 32, 32)) return NULL;
        EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, secret.ptr, 32);
        uint8_t derived[32];
        size_t length = sizeof(derived);
        if (key && EVP_PKEY_get_raw_public_key(key, derived, &length) == 1 &&
            length == 32 && !memcmp(derived, first.ptr, length)) return key;
        EVP_PKEY_free(key);
        return NULL;
    }
    if (!field(&pub, &second) || pub.len) return NULL;
    if (matches(type, "ecdsa-sha2-nistp384")) {
        bytes curve;
        if (!matches(first, "nistp384") || second.len != 97 || second.ptr[0] != 4 ||
            !field(body, &curve) || !equal(curve, first) || !field(body, &point) ||
            !equal(point, second) || !field(body, &secret) || !positive(secret, 49)) return NULL;
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY *key = NULL;
        BIGNUM *scalar = BN_secure_new();
        OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
        OSSL_PARAM *params = NULL;
        int valid = ctx && builder && scalar && BN_bin2bn(secret.ptr, (int)secret.len, scalar) &&
            OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "secp384r1", 0) &&
            OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, point.ptr, point.len) &&
            OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, scalar) &&
            (params = OSSL_PARAM_BLD_to_param(builder)) && EVP_PKEY_fromdata_init(ctx) > 0 &&
            EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) > 0;
        if (!valid) {
            EVP_PKEY_free(key);
            key = NULL;
        }
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(builder);
        BN_clear_free(scalar);
        EVP_PKEY_CTX_free(ctx);
        return key;
    }
    if (!matches(type, "ssh-rsa")) return NULL;
    bytes parts[6];
    for (int i = 0; i < 6; ++i)
        if (!field(body, &parts[i]) || !positive(parts[i], i == 1 ? 9 : 513)) return NULL;
    if (!equal(parts[0], second) || !equal(parts[1], first)) return NULL;
    return rsa_from_parts(parts);
}

static EVP_PKEY *openssh_key(bytes file, const char *passphrase) {
    static const char magic[] = "openssh-key-v1";
    bytes cipher, kdf, opts, pub, body, comment;
    uint32_t keys, check1, check2;
    if (file.len < sizeof(magic) || memcmp(file.ptr, magic, sizeof(magic))) return NULL;
    file.ptr += sizeof(magic);
    file.len -= sizeof(magic);
    if (!field(&file, &cipher) || !field(&file, &kdf) || !field(&file, &opts) ||
        !number(&file, &keys) || keys != 1 || !field(&file, &pub) ||
        !field(&file, &body) || file.len || !body.len) return NULL;
    if (matches(cipher, "none")) {
        if (!matches(kdf, "none") || opts.len || body.len % 8) return NULL;
    } else if (!matches(cipher, "aes256-ctr") || !matches(kdf, "bcrypt") ||
               !decrypt_key(body, opts, passphrase)) return NULL;

    if (!number(&body, &check1) || !number(&body, &check2) || check1 != check2) return NULL;
    EVP_PKEY *key = openssh_material(pub, &body);
    if (!key) return NULL;
    int valid = field(&body, &comment) && body.len < (matches(cipher, "none") ? 8 : 16);
    for (size_t i = 0; valid && i < body.len; ++i) valid = body.ptr[i] == i + 1;
    if (valid) return key;
    EVP_PKEY_free(key);
    return NULL;
}

static size_t rsa_der(EVP_PKEY *key, uint8_t *output, size_t capacity) {
    if (!key || !output) return 0;
    int count = i2d_PrivateKey(key, NULL);
    if (count <= 0 || (size_t)count > capacity || i2d_PrivateKey(key, &output) != count) return 0;
    return (size_t)count;
}

static int write_bn(EVP_PKEY *key, const char *name, uint8_t *output, int size) {
    BIGNUM *value = NULL;
    int ok = EVP_PKEY_get_bn_param(key, name, &value) && BN_bn2binpad(value, output, size) == size;
    BN_clear_free(value);
    return ok;
}

static int password_callback(char *buf, int size, int rwflag, void *userdata) {
    size_t length = strlen(userdata);
    if (rwflag || size <= 0 || length > (size_t)size) return -1;
    memcpy(buf, userdata, length);
    return (int)length;
}

size_t kc_private_key_import(const uint8_t *file, size_t length, const char *passphrase,
                             uint8_t *output, size_t capacity) {
    if (!file || !length || length > 32768 || !passphrase || !output) return 0;
    size_t result = 0;
    BIO *bio = BIO_new_mem_buf(file, (int)length);
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    if (!bio) return 0;
    static const char header[] = "-----BEGIN OPENSSH PRIVATE KEY-----";
    if (length >= sizeof(header)-1 && !memcmp(file, header, sizeof(header)-1)) {
        char *name = NULL, *info = NULL;
        unsigned char *raw = NULL;
        long len = 0;
        if (PEM_read_bio(bio, &name, &info, &raw, &len) == 1 && len > 0 &&
            !strcmp(name, "OPENSSH PRIVATE KEY") && !*info)
            key = openssh_key((bytes){raw, (size_t)len}, passphrase);
        OPENSSL_clear_free(raw, len > 0 ? (size_t)len : 0);
        OPENSSL_free(name);
        OPENSSL_free(info);
    } else {
        key = PEM_read_bio_PrivateKey(bio, NULL, password_callback, (void *)passphrase);
    }
    if (!key) goto end;
    int type = EVP_PKEY_base_id(key);
    int bits = EVP_PKEY_get_bits(key);
    if (type == EVP_PKEY_RSA) {
        if (bits != 2048 && bits != 3072 && bits != 4096) goto end;
    } else if (type == EVP_PKEY_EC) {
        char group[80];
        if (!EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) || strcmp(group, "secp384r1")) goto end;
    } else if (type != EVP_PKEY_ED25519) goto end;
    ctx = EVP_PKEY_CTX_new(key, NULL);
    if (!ctx || EVP_PKEY_check(ctx) != 1) goto end;
    if (type == EVP_PKEY_ED25519) {
        size_t count = capacity;
        if (EVP_PKEY_get_raw_private_key(key, output, &count) == 1 && count == 32) result = count;
    } else if (type == EVP_PKEY_EC) {
        if (capacity >= 48 && write_bn(key, OSSL_PKEY_PARAM_PRIV_KEY, output, 48)) result = 48;
    } else {
        result = rsa_der(key, output, capacity);
    }
end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    BIO_free(bio);
    ERR_clear_error();
    return result;
}
