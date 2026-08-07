/*
    monero_seed_words.c

    Convert between hexadecimal values and Monero legacy 25-word mnemonic seeds.

    Forward integer mode, default:
      Treat input as a mathematical hexadecimal Monero private scalar n, where:

          1 <= n < l

      and l is the Ed25519 subgroup order.

      The integer is encoded as Monero's 32-byte little-endian private-key
      representation before conversion to legacy seed words.

    Forward raw-key mode:
      --raw-key treats input as an already-encoded 32-byte / 64-hex-character
      Monero key/seed byte string and preserves byte order exactly.

    Invalid-key override:
      --allow-invalid-key permits zero or a value >= l to be encoded or decoded
      anyway.
      Monero reduces such legacy-seed bytes modulo l while restoring, so the
      restored spend key can differ from the supplied bytes.

    Random mode:
      --random creates an unbiased, nonzero scalar using the operating system
      CSPRNG and Monero's accept-below-15*l, reduce-modulo-l procedure.

    Reverse modes:
      --reverse decodes a 25-word seed and prints the canonical mathematical
      hexadecimal integer.

      --reverse-raw decodes a 25-word seed and prints the raw 32-byte Monero
      key/seed hex string, preserving byte order.

    Depends only on generated english.h:

        #define MONERO_ENGLISH_WORD_COUNT 1626u
        #define MONERO_ENGLISH_PREFIX_LENGTH 3u
        static const char *const monero_english_words[MONERO_ENGLISH_WORD_COUNT] = { ... };
*/

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "english.h"

#if CHAR_BIT != 8
#error "This program requires 8-bit bytes"
#endif

#ifndef MONERO_ENGLISH_WORD_COUNT
#error "english.h must define MONERO_ENGLISH_WORD_COUNT"
#endif

#ifndef MONERO_ENGLISH_PREFIX_LENGTH
#error "english.h must define MONERO_ENGLISH_PREFIX_LENGTH"
#endif

#if MONERO_ENGLISH_WORD_COUNT != 1626u
#error "Expected Monero English wordlist to contain exactly 1626 words"
#endif

#if MONERO_ENGLISH_PREFIX_LENGTH != 3u
#error "Expected Monero English unique prefix length to be exactly 3"
#endif

#define STATIC_ASSERT(name, condition) typedef char static_assert_##name[(condition) ? 1 : -1]

STATIC_ASSERT(monero_word_count_is_1626, MONERO_ENGLISH_WORD_COUNT == 1626u);
STATIC_ASSERT(monero_prefix_length_is_3, MONERO_ENGLISH_PREFIX_LENGTH == 3u);
STATIC_ASSERT(
    monero_word_array_length_matches_macro,
    (sizeof(monero_english_words) / sizeof(monero_english_words[0])) == MONERO_ENGLISH_WORD_COUNT
);

enum {
    SEED_BYTES = 32,
    HEX_SEED_CHARS = 64,
    MONERO_LEGACY_DATA_WORDS = 24,
    MONERO_LEGACY_TOTAL_WORDS = 25,
    ERROR_TEXT_MAX = 192,
    WORD_LENGTH_MAX = 64
};

typedef enum {
    INPUT_MODE_INTEGER,
    INPUT_MODE_RAW_KEY
} InputMode;

typedef enum {
    SCALAR_VALID,
    SCALAR_ZERO,
    SCALAR_NOT_CANONICAL
} ScalarValidity;

typedef enum {
    REVERSE_OUTPUT_INTEGER,
    REVERSE_OUTPUT_RAW_KEY
} ReverseOutputMode;

static void usage(const char *program_name);
static void secure_memzero(void *ptr, size_t len);
static void set_error(char *err, size_t err_len, const char *msg);
static void set_bad_char_error(char *err, size_t err_len, unsigned char ch);
static int ascii_lower(unsigned char ch);
static int hex_value(unsigned char c);
static const unsigned char *skip_leading_space_and_optional_0x(const unsigned char *p);
static int parse_hex_integer_le32(const char *input, uint8_t out[SEED_BYTES], char *err, size_t err_len);
static int parse_raw_key_hex32(const char *input, uint8_t out[SEED_BYTES], char *err, size_t err_len);
static int compare_le32(const uint8_t left[SEED_BYTES], const uint8_t right[SEED_BYTES]);
static int scalar_is_zero(const uint8_t scalar[SEED_BYTES]);
static ScalarValidity private_spend_key_validity(const uint8_t scalar[SEED_BYTES]);
static void subtract_le32(uint8_t value[SEED_BYTES], const uint8_t subtrahend[SEED_BYTES]);
static void reduce_mod_subgroup_order(uint8_t value[SEED_BYTES]);
static int generate_random_private_spend_key(uint8_t out[SEED_BYTES], char *err, size_t err_len);
static void report_invalid_private_spend_key(ScalarValidity validity, int allow_invalid_key, int reverse_mode);
static uint32_t load_u32_le(const uint8_t bytes[4]);
static void store_u32_le(uint32_t value, uint8_t out[4]);
static uint32_t crc32_update(uint32_t crc, const unsigned char *data, size_t len);
static uint32_t monero_checksum_index(const uint16_t indices[MONERO_LEGACY_DATA_WORDS]);
static int verify_seed_checksum(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS], char *err, size_t err_len);
static void seed_bytes_to_word_indices(const uint8_t seed[SEED_BYTES], uint16_t out_indices[MONERO_LEGACY_TOTAL_WORDS]);
static int word_indices_to_seed_bytes(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS], uint8_t out_seed[SEED_BYTES], char *err, size_t err_len);
static int validate_wordlist(void);
static int find_word_index_by_token(const char *token, size_t token_len, uint16_t *out_index, char *err, size_t err_len);
static int parse_seed_words_from_args(int argc, char **argv, int start_arg, uint16_t out_indices[MONERO_LEGACY_TOTAL_WORDS], char *err, size_t err_len);
static int print_word_indices(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS]);
static int print_raw_key_hex(const uint8_t seed[SEED_BYTES]);
static int print_integer_hex_from_le32(const uint8_t seed[SEED_BYTES]);
static int run_self_test(void);
static int run_forward(InputMode mode, const char *input, int allow_invalid_key);
static int run_random(void);
static int run_reverse(ReverseOutputMode output_mode, int argc, char **argv, int start_arg, int allow_invalid_key);

/*
 * Ed25519 subgroup order, little endian:
 *
 *   l = 2^252 + 27742317777372353535851937790883648493
 *     = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
 */
static const uint8_t ED25519_SUBGROUP_ORDER_LE[SEED_BYTES] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

/* 15*l, little endian. Monero accepts random candidates below this limit. */
static const uint8_t RANDOM_SCALAR_LIMIT_LE[SEED_BYTES] = {
    0xe3, 0x6a, 0x67, 0x72, 0x8b, 0xce, 0x13, 0x29,
    0x8f, 0x30, 0x82, 0x8c, 0x0b, 0xa4, 0x10, 0x39,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0
};

static void usage(const char *program_name) {
    fprintf(
        stderr,
        "Usage:\n"
        "  %s [--allow-invalid-key] [--integer] <hex-integer>\n"
        "  %s [--allow-invalid-key] --raw-key <64-hex-character-monero-key>\n"
        "  %s --random\n"
        "  %s --reverse [--allow-invalid-key] <25-word-seed>\n"
        "  %s --reverse-raw [--allow-invalid-key] <25-word-seed>\n"
        "  %s --self-test\n\n"
        "Modes:\n"
        "  --integer     Treat input as a mathematical hex integer. This is the default.\n"
        "                A valid private spend key must satisfy 1 <= n < l, where l is the\n"
        "                Ed25519 subgroup order. It is encoded as 32 little-endian bytes.\n"
        "  --raw-key     Treat input as an already-encoded 32-byte Monero key/seed hex string.\n"
        "                This mode requires exactly 64 hex digits, preserves byte order, and\n"
        "                interprets the scalar as little endian for validity checking.\n"
        "  --allow-invalid-key\n"
        "                Encode or decode zero or a non-canonical scalar anyway, with a\n"
        "                warning. With reverse modes, place this flag after the mode. Monero\n"
        "                reduces legacy-seed bytes modulo l during wallet restoration.\n"
        "  --random      Generate an unbiased nonzero private scalar using the OS CSPRNG and\n"
        "                print its 25-word legacy mnemonic. No input key is accepted.\n"
        "  --reverse     Decode a 25-word seed and print the canonical integer hex.\n"
        "                This is the inverse of default integer mode.\n"
        "  --reverse-raw Decode a 25-word seed and print the raw 64-character key hex.\n\n"
        "Examples:\n"
        "  %s 1\n"
        "  %s 1f3ac8\n"
        "  %s --raw-key c83a1f0000000000000000000000000000000000000000000000000000000000\n"
        "  %s --allow-invalid-key 0\n"
        "  %s --random\n"
        "  %s --reverse \"word1 word2 ... word25\"\n"
        "  %s --reverse-raw word1 word2 ... word25\n",
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name,
        program_name
    );
}

static void secure_memzero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;

    while (len > 0u) {
        *p = 0u;
        p++;
        len--;
    }
}

static void set_error(char *err, size_t err_len, const char *msg) {
    if (err != NULL && err_len > 0u) {
        (void)snprintf(err, err_len, "%s", msg);
        err[err_len - 1u] = '\0';
    }
}

static void set_bad_char_error(char *err, size_t err_len, unsigned char ch) {
    if (err == NULL || err_len == 0u) {
        return;
    }

    if (isprint(ch)) {
        (void)snprintf(err, err_len, "invalid non-hex character '%c'", (int)ch);
    } else {
        (void)snprintf(err, err_len, "invalid non-hex byte 0x%02x", (unsigned int)ch);
    }

    err[err_len - 1u] = '\0';
}

static int ascii_lower(unsigned char ch) {
    if (ch >= (unsigned char)'A' && ch <= (unsigned char)'Z') {
        return (int)(ch - (unsigned char)'A' + (unsigned char)'a');
    }

    return (int)ch;
}

static int hex_value(unsigned char c) {
    if (c >= (unsigned char)'0' && c <= (unsigned char)'9') {
        return (int)(c - (unsigned char)'0');
    }

    if (c >= (unsigned char)'a' && c <= (unsigned char)'f') {
        return (int)(c - (unsigned char)'a') + 10;
    }

    if (c >= (unsigned char)'A' && c <= (unsigned char)'F') {
        return (int)(c - (unsigned char)'A') + 10;
    }

    return -1;
}

static const unsigned char *skip_leading_space_and_optional_0x(const unsigned char *p) {
    while (*p != 0u && isspace(*p)) {
        p++;
    }

    if (p[0] == (unsigned char)'0' &&
        (p[1] == (unsigned char)'x' || p[1] == (unsigned char)'X')) {
        p += 2;
    }

    return p;
}

static int parse_hex_integer_le32(const char *input, uint8_t out[SEED_BYTES], char *err, size_t err_len) {
    const unsigned char *p;
    unsigned char digits[HEX_SEED_CHARS];
    size_t total_digits = 0u;
    size_t significant_digits = 0u;
    size_t i;
    int seen_nonzero = 0;

    memset(out, 0, SEED_BYTES);
    memset(digits, 0, sizeof(digits));

    if (input == NULL || out == NULL) {
        set_error(err, err_len, "internal error: invalid input pointer");
        return 0;
    }

    p = skip_leading_space_and_optional_0x((const unsigned char *)input);

    while (*p != 0u) {
        unsigned char ch = *p;
        int v;

        if (isspace(ch)) {
            p++;
            continue;
        }

        v = hex_value(ch);
        if (v < 0) {
            set_bad_char_error(err, err_len, ch);
            secure_memzero(digits, sizeof(digits));
            return 0;
        }

        total_digits++;

        if (!seen_nonzero) {
            if (v == 0) {
                p++;
                continue;
            }

            seen_nonzero = 1;
        }

        if (significant_digits >= HEX_SEED_CHARS) {
            set_error(err, err_len, "hex integer is too large; maximum is 2^256 - 1");
            secure_memzero(digits, sizeof(digits));
            return 0;
        }

        digits[significant_digits] = ch;
        significant_digits++;
        p++;
    }

    if (total_digits == 0u) {
        set_error(err, err_len, "expected at least one hex digit; use 0 for the integer zero");
        secure_memzero(digits, sizeof(digits));
        return 0;
    }

    if (significant_digits == 0u) {
        secure_memzero(digits, sizeof(digits));
        return 1;
    }

    for (i = 0u; i < significant_digits; i++) {
        int v = hex_value(digits[significant_digits - 1u - i]);
        size_t byte_index = i / 2u;

        if (byte_index >= SEED_BYTES || v < 0) {
            set_error(err, err_len, "internal error while encoding integer");
            secure_memzero(digits, sizeof(digits));
            secure_memzero(out, SEED_BYTES);
            return 0;
        }

        if ((i & 1u) == 0u) {
            out[byte_index] = (uint8_t)(out[byte_index] | (uint8_t)v);
        } else {
            out[byte_index] = (uint8_t)(out[byte_index] | (uint8_t)((unsigned int)v << 4));
        }
    }

    secure_memzero(digits, sizeof(digits));
    return 1;
}

static int parse_raw_key_hex32(const char *input, uint8_t out[SEED_BYTES], char *err, size_t err_len) {
    const unsigned char *p;
    unsigned char digits[HEX_SEED_CHARS];
    size_t digit_count = 0u;
    size_t i;

    memset(out, 0, SEED_BYTES);
    memset(digits, 0, sizeof(digits));

    if (input == NULL || out == NULL) {
        set_error(err, err_len, "internal error: invalid input pointer");
        return 0;
    }

    p = skip_leading_space_and_optional_0x((const unsigned char *)input);

    while (*p != 0u) {
        unsigned char ch = *p;

        if (isspace(ch)) {
            p++;
            continue;
        }

        if (hex_value(ch) < 0) {
            set_bad_char_error(err, err_len, ch);
            secure_memzero(digits, sizeof(digits));
            return 0;
        }

        if (digit_count >= HEX_SEED_CHARS) {
            set_error(err, err_len, "raw-key mode requires exactly 64 hex digits");
            secure_memzero(digits, sizeof(digits));
            return 0;
        }

        digits[digit_count] = ch;
        digit_count++;
        p++;
    }

    if (digit_count != HEX_SEED_CHARS) {
        set_error(err, err_len, "raw-key mode requires exactly 64 hex digits");
        secure_memzero(digits, sizeof(digits));
        return 0;
    }

    for (i = 0u; i < SEED_BYTES; i++) {
        int hi = hex_value(digits[i * 2u]);
        int lo = hex_value(digits[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            set_error(err, err_len, "internal error while parsing raw key");
            secure_memzero(digits, sizeof(digits));
            secure_memzero(out, SEED_BYTES);
            return 0;
        }

        out[i] = (uint8_t)(((unsigned int)hi << 4) | (unsigned int)lo);
    }

    secure_memzero(digits, sizeof(digits));
    return 1;
}

static int compare_le32(const uint8_t left[SEED_BYTES], const uint8_t right[SEED_BYTES]) {
    int i;

    for (i = SEED_BYTES - 1; i >= 0; i--) {
        if (left[i] < right[i]) {
            return -1;
        }
        if (left[i] > right[i]) {
            return 1;
        }
    }

    return 0;
}

static int scalar_is_zero(const uint8_t scalar[SEED_BYTES]) {
    size_t i;
    uint8_t combined = 0u;

    for (i = 0u; i < SEED_BYTES; i++) {
        combined = (uint8_t)(combined | scalar[i]);
    }

    return combined == 0u;
}

static ScalarValidity private_spend_key_validity(const uint8_t scalar[SEED_BYTES]) {
    if (scalar_is_zero(scalar)) {
        return SCALAR_ZERO;
    }

    if (compare_le32(scalar, ED25519_SUBGROUP_ORDER_LE) >= 0) {
        return SCALAR_NOT_CANONICAL;
    }

    return SCALAR_VALID;
}

static void subtract_le32(uint8_t value[SEED_BYTES], const uint8_t subtrahend[SEED_BYTES]) {
    size_t i;
    unsigned int borrow = 0u;

    for (i = 0u; i < SEED_BYTES; i++) {
        unsigned int minuend = (unsigned int)value[i];
        unsigned int amount = (unsigned int)subtrahend[i] + borrow;

        value[i] = (uint8_t)(minuend - amount);
        borrow = minuend < amount ? 1u : 0u;
    }
}

static void reduce_mod_subgroup_order(uint8_t value[SEED_BYTES]) {
    while (compare_le32(value, ED25519_SUBGROUP_ORDER_LE) >= 0) {
        subtract_le32(value, ED25519_SUBGROUP_ORDER_LE);
    }
}

static int generate_random_private_spend_key(uint8_t out[SEED_BYTES], char *err, size_t err_len) {
    FILE *random_file;
    int success = 0;

    memset(out, 0, SEED_BYTES);

    random_file = fopen("/dev/urandom", "rb");
    if (random_file == NULL) {
        set_error(err, err_len, "could not open operating-system CSPRNG at /dev/urandom");
        return 0;
    }

    for (;;) {
        size_t offset = 0u;

        while (offset < SEED_BYTES) {
            size_t received = fread(out + offset, 1u, SEED_BYTES - offset, random_file);

            if (received == 0u) {
                if (ferror(random_file)) {
                    set_error(err, err_len, "failed while reading from /dev/urandom");
                } else {
                    set_error(err, err_len, "unexpected end of file while reading /dev/urandom");
                }
                goto cleanup;
            }

            offset += received;
        }

        /* Match Monero random32_unbiased: accept below 15*l, reduce, reject zero. */
        if (compare_le32(out, RANDOM_SCALAR_LIMIT_LE) >= 0) {
            secure_memzero(out, SEED_BYTES);
            continue;
        }

        reduce_mod_subgroup_order(out);

        if (!scalar_is_zero(out)) {
            success = 1;
            break;
        }
    }

cleanup:
    if (fclose(random_file) != 0 && success) {
        set_error(err, err_len, "failed to close /dev/urandom after reading random bytes");
        success = 0;
    }

    if (!success) {
        secure_memzero(out, SEED_BYTES);
    }

    return success;
}

static void report_invalid_private_spend_key(
    ScalarValidity validity,
    int allow_invalid_key,
    int reverse_mode
) {
    const char *reason = validity == SCALAR_ZERO
        ? "the scalar is zero"
        : "the little-endian scalar is greater than or equal to the Ed25519 subgroup order l";

    fprintf(stderr, "warning: input is not a valid Monero private spend key: %s\n", reason);
    fprintf(
        stderr,
        "warning: valid private spend keys satisfy 1 <= scalar < "
        "0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed\n"
    );

    if (!allow_invalid_key) {
        fprintf(
            stderr,
            reverse_mode
                ? "error: refusing to output a decoded invalid private spend key\n"
                : "error: refusing to generate a mnemonic from the invalid key\n"
        );
        fprintf(
            stderr,
            reverse_mode
                ? "error: place --allow-invalid-key after the reverse mode to output the exact "
                  "decoded value anyway\n"
                : "error: use --allow-invalid-key to encode the exact bytes anyway, or --random "
                  "to generate a fresh valid key\n"
        );
        return;
    }

    fprintf(
        stderr,
        reverse_mode
            ? "warning: --allow-invalid-key was specified; outputting the exact decoded value anyway\n"
            : "warning: --allow-invalid-key was specified; encoding the exact bytes anyway\n"
    );
    if (validity == SCALAR_ZERO) {
        fprintf(
            stderr,
            "warning: Monero's legacy restore reduction leaves zero unchanged; this is not a "
            "safe or usable private spend key\n"
        );
    } else {
        fprintf(
            stderr,
            "warning: Monero reduces restored legacy-seed bytes modulo l, so the wallet's "
            "actual spend key and canonical mnemonic will differ\n"
        );
    }
}

static uint32_t load_u32_le(const uint8_t bytes[4]) {
    return ((uint32_t)bytes[0]) |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

static void store_u32_le(uint32_t value, uint8_t out[4]) {
    out[0] = (uint8_t)(value & 0xffu);
    out[1] = (uint8_t)((value >> 8) & 0xffu);
    out[2] = (uint8_t)((value >> 16) & 0xffu);
    out[3] = (uint8_t)((value >> 24) & 0xffu);
}

static uint32_t crc32_update(uint32_t crc, const unsigned char *data, size_t len) {
    size_t i;

    crc ^= 0xffffffffu;

    for (i = 0u; i < len; i++) {
        unsigned int bit;

        crc ^= (uint32_t)data[i];

        for (bit = 0u; bit < 8u; bit++) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0xedb88320u;
            } else {
                crc >>= 1;
            }
        }
    }

    return crc ^ 0xffffffffu;
}

static uint32_t monero_checksum_index(const uint16_t indices[MONERO_LEGACY_DATA_WORDS]) {
    uint32_t crc = 0u;
    size_t i;

    for (i = 0u; i < MONERO_LEGACY_DATA_WORDS; i++) {
        const uint16_t index = indices[i];
        const char *word;

        if (index >= MONERO_ENGLISH_WORD_COUNT) {
            return 0u;
        }

        word = monero_english_words[index];
        crc = crc32_update(
            crc,
            (const unsigned char *)word,
            (size_t)MONERO_ENGLISH_PREFIX_LENGTH
        );
    }

    return crc % (uint32_t)MONERO_LEGACY_DATA_WORDS;
}

static int verify_seed_checksum(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS], char *err, size_t err_len) {
    uint32_t checksum_index;
    uint16_t expected_word_index;

    checksum_index = monero_checksum_index(indices);
    expected_word_index = indices[checksum_index];

    if (indices[MONERO_LEGACY_DATA_WORDS] != expected_word_index) {
        set_error(err, err_len, "invalid seed checksum word");
        return 0;
    }

    return 1;
}

static void seed_bytes_to_word_indices(const uint8_t seed[SEED_BYTES], uint16_t out_indices[MONERO_LEGACY_TOTAL_WORDS]) {
    size_t chunk_offset;
    size_t word_index = 0u;
    const uint32_t n = (uint32_t)MONERO_ENGLISH_WORD_COUNT;

    for (chunk_offset = 0u; chunk_offset < SEED_BYTES; chunk_offset += 4u) {
        uint32_t x = load_u32_le(&seed[chunk_offset]);

        uint32_t w1 = x % n;
        uint32_t w2 = ((x / n) + w1) % n;
        uint32_t w3 = (((x / n) / n) + w2) % n;

        out_indices[word_index] = (uint16_t)w1;
        word_index++;

        out_indices[word_index] = (uint16_t)w2;
        word_index++;

        out_indices[word_index] = (uint16_t)w3;
        word_index++;
    }

    out_indices[MONERO_LEGACY_DATA_WORDS] = out_indices[monero_checksum_index(out_indices)];
}

static int word_indices_to_seed_bytes(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS], uint8_t out_seed[SEED_BYTES], char *err, size_t err_len) {
    size_t triple_index;
    const uint64_t n = (uint64_t)MONERO_ENGLISH_WORD_COUNT;

    memset(out_seed, 0, SEED_BYTES);

    if (!verify_seed_checksum(indices, err, err_len)) {
        return 0;
    }

    for (triple_index = 0u; triple_index < MONERO_LEGACY_DATA_WORDS / 3u; triple_index++) {
        const uint64_t w1 = (uint64_t)indices[triple_index * 3u];
        const uint64_t w2 = (uint64_t)indices[triple_index * 3u + 1u];
        const uint64_t w3 = (uint64_t)indices[triple_index * 3u + 2u];
        uint64_t d1;
        uint64_t d2;
        uint64_t value64;
        uint32_t value32;

        if (w1 >= n || w2 >= n || w3 >= n) {
            set_error(err, err_len, "word index out of range while decoding seed");
            secure_memzero(out_seed, SEED_BYTES);
            return 0;
        }

        d1 = (n - w1 + w2) % n;
        d2 = (n - w2 + w3) % n;
        value64 = w1 + n * d1 + n * n * d2;

        if (value64 > 0xffffffffu) {
            set_error(err, err_len, "seed contains a word triplet that cannot encode a 32-bit value");
            secure_memzero(out_seed, SEED_BYTES);
            return 0;
        }

        value32 = (uint32_t)value64;

        if ((value32 % (uint32_t)n) != (uint32_t)w1) {
            set_error(err, err_len, "seed contains an invalid word triplet");
            secure_memzero(out_seed, SEED_BYTES);
            return 0;
        }

        store_u32_le(value32, &out_seed[triple_index * 4u]);
    }

    return 1;
}

static int validate_wordlist(void) {
    size_t i;

    for (i = 0u; i < MONERO_ENGLISH_WORD_COUNT; i++) {
        const char *word = monero_english_words[i];
        size_t len;
        size_t j;

        if (word == NULL) {
            fprintf(stderr, "error: english.h contains a NULL word at index %lu\n", (unsigned long)i);
            return 0;
        }

        len = strlen(word);

        if (len < (size_t)MONERO_ENGLISH_PREFIX_LENGTH) {
            fprintf(stderr, "error: wordlist entry %lu is shorter than the checksum prefix length\n", (unsigned long)i);
            return 0;
        }

        if (len > (size_t)WORD_LENGTH_MAX) {
            fprintf(stderr, "error: wordlist entry %lu is unreasonably long\n", (unsigned long)i);
            return 0;
        }

        for (j = 0u; j < len; j++) {
            unsigned char ch = (unsigned char)word[j];

            if (ch < (unsigned char)'a' || ch > (unsigned char)'z') {
                fprintf(stderr, "error: wordlist entry %lu contains a non-lowercase-ascii character\n", (unsigned long)i);
                return 0;
            }
        }
    }

    for (i = 0u; i < MONERO_ENGLISH_WORD_COUNT; i++) {
        size_t j;

        for (j = i + 1u; j < MONERO_ENGLISH_WORD_COUNT; j++) {
            if (strcmp(monero_english_words[i], monero_english_words[j]) == 0) {
                fprintf(stderr, "error: duplicate wordlist entry at indices %lu and %lu\n", (unsigned long)i, (unsigned long)j);
                return 0;
            }

            if (strncmp(
                    monero_english_words[i],
                    monero_english_words[j],
                    (size_t)MONERO_ENGLISH_PREFIX_LENGTH
                ) == 0) {
                fprintf(
                    stderr,
                    "error: duplicate checksum prefix at wordlist indices %lu and %lu\n",
                    (unsigned long)i,
                    (unsigned long)j
                );
                return 0;
            }
        }
    }

    return 1;
}

static int find_word_index_by_token(const char *token, size_t token_len, uint16_t *out_index, char *err, size_t err_len) {
    size_t i;
    size_t j;

    if (token == NULL || out_index == NULL) {
        set_error(err, err_len, "internal error: invalid word token pointer");
        return 0;
    }

    if (token_len < (size_t)MONERO_ENGLISH_PREFIX_LENGTH) {
        set_error(err, err_len, "seed words must contain either full words or exact 3-letter prefixes");
        return 0;
    }

    for (j = 0u; j < token_len; j++) {
        unsigned char ch = (unsigned char)token[j];

        if (!((ch >= (unsigned char)'a' && ch <= (unsigned char)'z') ||
              (ch >= (unsigned char)'A' && ch <= (unsigned char)'Z'))) {
            set_error(err, err_len, "seed contains a non-ascii-letter word token");
            return 0;
        }
    }

    /*
        Case 1: exact 3-letter Monero prefix.

        Monero English words have unique 3-letter prefixes, so a token
        whose length is exactly MONERO_ENGLISH_PREFIX_LENGTH may be decoded
        by prefix.
    */
    if (token_len == (size_t)MONERO_ENGLISH_PREFIX_LENGTH) {
        for (i = 0u; i < MONERO_ENGLISH_WORD_COUNT; i++) {
            int matched = 1;

            for (j = 0u; j < (size_t)MONERO_ENGLISH_PREFIX_LENGTH; j++) {
                int a = ascii_lower((unsigned char)token[j]);
                int b = ascii_lower((unsigned char)monero_english_words[i][j]);

                if (a != b) {
                    matched = 0;
                    break;
                }
            }

            if (matched) {
                *out_index = (uint16_t)i;
                return 1;
            }
        }

        set_error(err, err_len, "seed contains a 3-letter prefix not present in the Monero English wordlist");
        return 0;
    }

    /*
        Case 2: full exact word.

        Longer tokens must be real full words. This rejects bogus tokens
        like "notaword" even if their first 3 letters are a valid prefix.
    */
    for (i = 0u; i < MONERO_ENGLISH_WORD_COUNT; i++) {
        const char *word = monero_english_words[i];
        size_t word_len = strlen(word);
        int matched = 1;

        if (word_len != token_len) {
            continue;
        }

        for (j = 0u; j < token_len; j++) {
            int a = ascii_lower((unsigned char)token[j]);
            int b = ascii_lower((unsigned char)word[j]);

            if (a != b) {
                matched = 0;
                break;
            }
        }

        if (matched) {
            *out_index = (uint16_t)i;
            return 1;
        }
    }

    set_error(err, err_len, "seed contains a token that is neither a full Monero English word nor an exact 3-letter prefix");
    return 0;
}

static int parse_seed_words_from_args(int argc, char **argv, int start_arg, uint16_t out_indices[MONERO_LEGACY_TOTAL_WORDS], char *err, size_t err_len) {
    int arg_index;
    size_t word_count = 0u;

    memset(out_indices, 0, sizeof(uint16_t) * (size_t)MONERO_LEGACY_TOTAL_WORDS);

    if (argc <= start_arg) {
        set_error(err, err_len, "expected a 25-word Monero legacy seed");
        return 0;
    }

    for (arg_index = start_arg; arg_index < argc; arg_index++) {
        const char *s = argv[arg_index];
        size_t pos = 0u;

        if (s == NULL) {
            set_error(err, err_len, "internal error: null argv entry");
            return 0;
        }

        while (s[pos] != '\0') {
            size_t token_start;
            size_t token_len;

            while (s[pos] != '\0' && isspace((unsigned char)s[pos])) {
                pos++;
            }

            if (s[pos] == '\0') {
                break;
            }

            token_start = pos;

            while (s[pos] != '\0' && !isspace((unsigned char)s[pos])) {
                pos++;
            }

            token_len = pos - token_start;

            if (word_count >= (size_t)MONERO_LEGACY_TOTAL_WORDS) {
                set_error(err, err_len, "too many seed words; expected exactly 25");
                return 0;
            }

            if (!find_word_index_by_token(&s[token_start], token_len, &out_indices[word_count], err, err_len)) {
                return 0;
            }

            word_count++;
        }
    }

    if (word_count != (size_t)MONERO_LEGACY_TOTAL_WORDS) {
        set_error(err, err_len, "wrong number of seed words; expected exactly 25");
        return 0;
    }

    return 1;
}

static int print_word_indices(const uint16_t indices[MONERO_LEGACY_TOTAL_WORDS]) {
    size_t i;

    for (i = 0u; i < MONERO_LEGACY_TOTAL_WORDS; i++) {
        if (indices[i] >= MONERO_ENGLISH_WORD_COUNT) {
            fprintf(stderr, "error: internal word index out of range\n");
            return 0;
        }

        if (i > 0u && putchar(' ') == EOF) {
            return 0;
        }

        if (fputs(monero_english_words[indices[i]], stdout) == EOF) {
            return 0;
        }
    }

    if (putchar('\n') == EOF) {
        return 0;
    }

    if (fflush(stdout) == EOF) {
        return 0;
    }

    return 1;
}

static int print_raw_key_hex(const uint8_t seed[SEED_BYTES]) {
    size_t i;

    for (i = 0u; i < SEED_BYTES; i++) {
        if (printf("%02x", (unsigned int)seed[i]) < 0) {
            return 0;
        }
    }

    if (putchar('\n') == EOF) {
        return 0;
    }

    if (fflush(stdout) == EOF) {
        return 0;
    }

    return 1;
}

static int print_integer_hex_from_le32(const uint8_t seed[SEED_BYTES]) {
    int i;

    for (i = SEED_BYTES - 1; i >= 0; i--) {
        if (seed[i] != 0u) {
            break;
        }
    }

    if (i < 0) {
        if (puts("0") == EOF) {
            return 0;
        }
        return 1;
    }

    if (printf("%x", (unsigned int)seed[i]) < 0) {
        return 0;
    }

    i--;
    while (i >= 0) {
        if (printf("%02x", (unsigned int)seed[i]) < 0) {
            return 0;
        }
        i--;
    }

    if (putchar('\n') == EOF) {
        return 0;
    }

    if (fflush(stdout) == EOF) {
        return 0;
    }

    return 1;
}

static int run_self_test(void) {
    static const unsigned char crc_test[] = "123456789";

    uint8_t seed[SEED_BYTES];
    uint8_t seed_raw[SEED_BYTES];
    uint8_t seed_decoded[SEED_BYTES];
    uint16_t indices[MONERO_LEGACY_TOTAL_WORDS];
    char err[ERROR_TEXT_MAX];
    size_t i;

    memset(seed, 0, sizeof(seed));
    memset(seed_raw, 0, sizeof(seed_raw));
    memset(seed_decoded, 0, sizeof(seed_decoded));
    memset(indices, 0, sizeof(indices));
    memset(err, 0, sizeof(err));

    if (crc32_update(0u, crc_test, sizeof(crc_test) - 1u) != 0xcbf43926u) {
        fprintf(stderr, "error: crc32 self-test failed\n");
        return 0;
    }

    if (!validate_wordlist()) {
        return 0;
    }

    if (!parse_hex_integer_le32("1f3ac8", seed, err, sizeof(err))) {
        fprintf(stderr, "error: integer parse self-test failed: %s\n", err);
        return 0;
    }

    if (seed[0] != 0xc8u || seed[1] != 0x3au || seed[2] != 0x1fu || seed[3] != 0x00u) {
        fprintf(stderr, "error: little-endian integer encoding self-test failed\n");
        return 0;
    }

    if (!parse_raw_key_hex32(
            "c83a1f0000000000000000000000000000000000000000000000000000000000",
            seed_raw,
            err,
            sizeof(err)
        )) {
        fprintf(stderr, "error: raw key parse self-test failed: %s\n", err);
        return 0;
    }

    if (memcmp(seed, seed_raw, sizeof(seed)) != 0) {
        fprintf(stderr, "error: integer/raw equivalence self-test failed\n");
        return 0;
    }

    if (private_spend_key_validity(seed) != SCALAR_VALID) {
        fprintf(stderr, "error: valid scalar classification self-test failed\n");
        return 0;
    }

    if (!parse_raw_key_hex32(
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            seed_raw,
            err,
            sizeof(err)
        ) || private_spend_key_validity(seed_raw) != SCALAR_VALID) {
        fprintf(stderr, "error: l-1 scalar classification self-test failed\n");
        return 0;
    }

    if (!parse_raw_key_hex32(
            "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            seed_raw,
            err,
            sizeof(err)
        ) || private_spend_key_validity(seed_raw) != SCALAR_NOT_CANONICAL) {
        fprintf(stderr, "error: l scalar classification self-test failed\n");
        return 0;
    }

    memcpy(seed_decoded, seed_raw, sizeof(seed_decoded));
    reduce_mod_subgroup_order(seed_decoded);
    if (!scalar_is_zero(seed_decoded)) {
        fprintf(stderr, "error: l modulo l reduction self-test failed\n");
        return 0;
    }

    if (!parse_raw_key_hex32(
            "eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            seed_decoded,
            err,
            sizeof(err)
        )) {
        fprintf(stderr, "error: l+1 parse self-test failed: %s\n", err);
        return 0;
    }
    reduce_mod_subgroup_order(seed_decoded);
    if (seed_decoded[0] != 1u) {
        fprintf(stderr, "error: l+1 modulo l reduction self-test failed\n");
        return 0;
    }
    for (i = 1u; i < SEED_BYTES; i++) {
        if (seed_decoded[i] != 0u) {
            fprintf(stderr, "error: l+1 modulo l reduction high-byte self-test failed\n");
            return 0;
        }
    }

    seed_bytes_to_word_indices(seed, indices);

    if (!verify_seed_checksum(indices, err, sizeof(err))) {
        fprintf(stderr, "error: generated checksum self-test failed: %s\n", err);
        return 0;
    }

    if (!word_indices_to_seed_bytes(indices, seed_decoded, err, sizeof(err))) {
        fprintf(stderr, "error: reverse decode self-test failed: %s\n", err);
        return 0;
    }

    if (memcmp(seed, seed_decoded, sizeof(seed)) != 0) {
        fprintf(stderr, "error: reverse decode roundtrip self-test failed\n");
        return 0;
    }

    memset(seed, 0, sizeof(seed));
    if (private_spend_key_validity(seed) != SCALAR_ZERO) {
        fprintf(stderr, "error: zero scalar classification self-test failed\n");
        return 0;
    }
    seed_bytes_to_word_indices(seed, indices);

    for (i = 0u; i < MONERO_LEGACY_TOTAL_WORDS; i++) {
        if (indices[i] != 0u) {
            fprintf(stderr, "error: zero-seed self-test failed at word index %lu\n", (unsigned long)i);
            return 0;
        }
    }

    if (!word_indices_to_seed_bytes(indices, seed_decoded, err, sizeof(err))) {
        fprintf(stderr, "error: zero-seed reverse self-test failed: %s\n", err);
        return 0;
    }

    for (i = 0u; i < SEED_BYTES; i++) {
        if (seed_decoded[i] != 0u) {
            fprintf(stderr, "error: zero-seed reverse bytes self-test failed\n");
            return 0;
        }
    }

    if (parse_hex_integer_le32(
            "10000000000000000000000000000000000000000000000000000000000000000",
            seed,
            err,
            sizeof(err)
        )) {
        fprintf(stderr, "error: oversized integer rejection self-test failed\n");
        return 0;
    }

    secure_memzero(seed, sizeof(seed));
    secure_memzero(seed_raw, sizeof(seed_raw));
    secure_memzero(seed_decoded, sizeof(seed_decoded));
    secure_memzero(indices, sizeof(indices));
    secure_memzero(err, sizeof(err));

    puts("self-test: ok");
    return 1;
}

static int run_forward(InputMode mode, const char *input, int allow_invalid_key) {
    uint8_t seed[SEED_BYTES];
    uint16_t indices[MONERO_LEGACY_TOTAL_WORDS];
    char err[ERROR_TEXT_MAX];
    ScalarValidity validity;
    int status = EXIT_FAILURE;

    memset(seed, 0, sizeof(seed));
    memset(indices, 0, sizeof(indices));
    memset(err, 0, sizeof(err));

    if (mode == INPUT_MODE_INTEGER) {
        if (!parse_hex_integer_le32(input, seed, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err);
            goto cleanup;
        }
    } else {
        if (!parse_raw_key_hex32(input, seed, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err);
            goto cleanup;
        }
    }

    validity = private_spend_key_validity(seed);
    if (validity != SCALAR_VALID) {
        report_invalid_private_spend_key(validity, allow_invalid_key, 0);
        if (!allow_invalid_key) {
            goto cleanup;
        }
    }

    seed_bytes_to_word_indices(seed, indices);

    if (!print_word_indices(indices)) {
        fprintf(stderr, "error: failed to write mnemonic to stdout\n");
        goto cleanup;
    }

    status = EXIT_SUCCESS;

cleanup:
    secure_memzero(seed, sizeof(seed));
    secure_memzero(indices, sizeof(indices));
    secure_memzero(err, sizeof(err));

    return status;
}

static int run_random(void) {
    uint8_t seed[SEED_BYTES];
    uint16_t indices[MONERO_LEGACY_TOTAL_WORDS];
    char err[ERROR_TEXT_MAX];
    int status = EXIT_FAILURE;

    memset(seed, 0, sizeof(seed));
    memset(indices, 0, sizeof(indices));
    memset(err, 0, sizeof(err));

    if (!generate_random_private_spend_key(seed, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err);
        goto cleanup;
    }

    if (private_spend_key_validity(seed) != SCALAR_VALID) {
        fprintf(stderr, "error: internal error: random generator produced an invalid scalar\n");
        goto cleanup;
    }

    seed_bytes_to_word_indices(seed, indices);

    if (!print_word_indices(indices)) {
        fprintf(stderr, "error: failed to write mnemonic to stdout\n");
        goto cleanup;
    }

    status = EXIT_SUCCESS;

cleanup:
    secure_memzero(seed, sizeof(seed));
    secure_memzero(indices, sizeof(indices));
    secure_memzero(err, sizeof(err));

    return status;
}

static int run_reverse(
    ReverseOutputMode output_mode,
    int argc,
    char **argv,
    int start_arg,
    int allow_invalid_key
) {
    uint8_t seed[SEED_BYTES];
    uint16_t indices[MONERO_LEGACY_TOTAL_WORDS];
    char err[ERROR_TEXT_MAX];
    ScalarValidity validity;
    int status = EXIT_FAILURE;

    memset(seed, 0, sizeof(seed));
    memset(indices, 0, sizeof(indices));
    memset(err, 0, sizeof(err));

    if (!parse_seed_words_from_args(argc, argv, start_arg, indices, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err);
        goto cleanup;
    }

    if (!word_indices_to_seed_bytes(indices, seed, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err);
        goto cleanup;
    }

    validity = private_spend_key_validity(seed);
    if (validity != SCALAR_VALID) {
        report_invalid_private_spend_key(validity, allow_invalid_key, 1);
        if (!allow_invalid_key) {
            goto cleanup;
        }
    }

    if (output_mode == REVERSE_OUTPUT_INTEGER) {
        if (!print_integer_hex_from_le32(seed)) {
            fprintf(stderr, "error: failed to write integer hex to stdout\n");
            goto cleanup;
        }
    } else {
        if (!print_raw_key_hex(seed)) {
            fprintf(stderr, "error: failed to write raw key hex to stdout\n");
            goto cleanup;
        }
    }

    status = EXIT_SUCCESS;

cleanup:
    secure_memzero(seed, sizeof(seed));
    secure_memzero(indices, sizeof(indices));
    secure_memzero(err, sizeof(err));

    return status;
}

int main(int argc, char **argv) {
    InputMode forward_mode = INPUT_MODE_INTEGER;
    const char *forward_input = NULL;
    int allow_invalid_key = 0;
    int forward_mode_was_set = 0;
    int i;

    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        return run_self_test() ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (argc >= 3 && strcmp(argv[1], "--reverse") == 0) {
        int reverse_start_arg = 2;
        int reverse_allow_invalid_key = 0;

        if (strcmp(argv[2], "--allow-invalid-key") == 0) {
            reverse_start_arg = 3;
            reverse_allow_invalid_key = 1;
        }

        if (!validate_wordlist()) {
            return EXIT_FAILURE;
        }
        return run_reverse(
            REVERSE_OUTPUT_INTEGER,
            argc,
            argv,
            reverse_start_arg,
            reverse_allow_invalid_key
        );
    }

    if (argc >= 3 && strcmp(argv[1], "--reverse-raw") == 0) {
        int reverse_start_arg = 2;
        int reverse_allow_invalid_key = 0;

        if (strcmp(argv[2], "--allow-invalid-key") == 0) {
            reverse_start_arg = 3;
            reverse_allow_invalid_key = 1;
        }

        if (!validate_wordlist()) {
            return EXIT_FAILURE;
        }
        return run_reverse(
            REVERSE_OUTPUT_RAW_KEY,
            argc,
            argv,
            reverse_start_arg,
            reverse_allow_invalid_key
        );
    }

    if (argc == 2 && strcmp(argv[1], "--random") == 0) {
        if (!validate_wordlist()) {
            return EXIT_FAILURE;
        }
        return run_random();
    }

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--allow-invalid-key") == 0) {
            if (allow_invalid_key) {
                fprintf(stderr, "error: --allow-invalid-key was specified more than once\n");
                usage(argv[0]);
                return EXIT_FAILURE;
            }
            allow_invalid_key = 1;
            continue;
        }

        if (strcmp(argv[i], "--integer") == 0 || strcmp(argv[i], "--raw-key") == 0) {
            InputMode requested_mode = strcmp(argv[i], "--integer") == 0
                ? INPUT_MODE_INTEGER
                : INPUT_MODE_RAW_KEY;

            if (forward_mode_was_set) {
                fprintf(stderr, "error: specify only one of --integer and --raw-key\n");
                usage(argv[0]);
                return EXIT_FAILURE;
            }

            forward_mode = requested_mode;
            forward_mode_was_set = 1;
            continue;
        }

        if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown or misplaced option: %s\n", argv[i]);
            usage(argv[0]);
            return EXIT_FAILURE;
        }

        if (forward_input != NULL) {
            fprintf(stderr, "error: forward mode accepts exactly one hexadecimal input\n");
            usage(argv[0]);
            return EXIT_FAILURE;
        }

        forward_input = argv[i];
    }

    if (forward_input == NULL) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (!validate_wordlist()) {
        return EXIT_FAILURE;
    }

    return run_forward(forward_mode, forward_input, allow_invalid_key);
}
