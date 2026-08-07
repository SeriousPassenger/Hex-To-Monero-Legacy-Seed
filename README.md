# Hex-To-Monero-Legacy-Seed

**C99 utility for validating and converting Monero private spend keys to and from legacy 25-word mnemonic seeds. It can also explicitly encode arbitrary 32-byte values for testing.**

This project implements Monero's legacy mnemonic encoding format:

- 32 bytes / 256 bits of data
- 24 data words
- 1 checksum word
- Monero English wordlist with 1626 words
- 3-letter unique word prefixes

## Valid Private Spend Key Range

In default mode, the input is interpreted as a hexadecimal integer `n`:

```text
1 <= n < l
```

where the Ed25519 subgroup order is:

```text
l = 2^252 + 27742317777372353535851937790883648493
  = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
```

Zero and values greater than or equal to `l` are not valid nonzero canonical Monero private spend keys. They are rejected by default.

The integer is encoded into Monero's 32-byte little-endian private-key representation before conversion to a legacy 25-word mnemonic. In `--raw-key` mode, the supplied 64-character byte string is therefore interpreted as a **little-endian** scalar for validation. Do not compare a displayed raw Monero key lexicographically against the big-endian hexadecimal value of `l`.

Values greater than or equal to `2^256` cannot be represented exactly by a single legacy 25-word Monero seed and are rejected.

## Modes

### Default integer mode

Treats the input as a mathematical hexadecimal integer and requires it to be in the valid private spend key range `1 <= n < l`.

```bash
./build/monero_seed_words 1f3ac8
```

This integer is encoded as 32 little-endian bytes before conversion.

For example:

```text
1f3ac8
```

becomes the raw 32-byte Monero key representation:

```text
c83a1f0000000000000000000000000000000000000000000000000000000000
```

### Explicit integer mode

Equivalent to default mode:

```bash
./build/monero_seed_words --integer 1f3ac8
```

### Raw key mode

Treats the input as an already-encoded 32-byte Monero key/seed hex string.

This mode requires exactly 64 hex characters and preserves byte order exactly. The bytes are interpreted as a little-endian scalar and must represent a value in `1 <= scalar < l`.

```bash
./build/monero_seed_words --raw-key c83a1f0000000000000000000000000000000000000000000000000000000000
```

### Explicit invalid-key override

The legacy mnemonic format itself can encode any 32-byte value, even when that value is not a valid private spend key. Use `--allow-invalid-key` to request this deliberately:

```bash
./build/monero_seed_words --allow-invalid-key 0
```

or:

```bash
./build/monero_seed_words --allow-invalid-key --raw-key ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
```

The program prints prominent warnings to standard error but writes the exact-byte mnemonic to standard output.

This override is for testing, data conversion, and investigation. It should not be used to create a wallet. If `s >= l`, Monero's legacy mnemonic restoration path reduces the decoded bytes to `s mod l`, so the restored wallet uses a different private spend key and canonical mnemonic. Zero remains zero after reduction and is unsafe.

Reverse modes also validate the decoded scalar. Place the override after the reverse mode when intentionally decoding an invalid value:

```bash
./build/monero_seed_words --reverse-raw --allow-invalid-key "word1 word2 ... word25"
```

### Random valid key mode

Generate a fresh unbiased, nonzero private spend key and print its mnemonic:

```bash
./build/monero_seed_words --random
```

This reads entropy from `/dev/urandom`, accepts random 256-bit candidates below `15*l`, reduces them modulo `l`, and retries if the result is zero. This matches the scalar-normalization logic in Monero's `random32_unbiased`; it does not SHA-256 the random value.

### Reverse mode

Decodes a 25-word Monero legacy seed, validates that its bytes form a nonzero canonical private scalar, and prints the canonical integer hex.

```bash
./build/monero_seed_words --reverse "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
1f3ac8
```

### Reverse raw mode

Decodes a 25-word Monero legacy seed, validates that its bytes form a nonzero canonical private scalar, and prints the raw 64-character Monero key/seed hex.

```bash
./build/monero_seed_words --reverse-raw "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
c83a1f0000000000000000000000000000000000000000000000000000000000
```

## What Monero Does With Scalars

Monero uses different handling depending on how key material enters the wallet:

- Normal key generation calls `random32_unbiased`: it samples fresh random bytes, rejects candidates outside the accepted unbiased range, reduces modulo `l`, and retries if the result is zero. It does not SHA-256 an unsuitable value.
- Restoring a legacy 25-word mnemonic decodes all 32 bytes and the key-generation path applies `sc_reduce32`. A non-canonical value therefore becomes `s mod l` rather than remaining the exact supplied 32-byte value.
- Importing an explicit private key through APIs that call `secret_key_to_public_key` rejects a non-canonical scalar through `sc_check` instead of replacing it with a random key.

Relevant upstream code:

- [Monero scalar generation, reduction, and validation](https://github.com/monero-project/monero/blob/87f8b6d02269d88b09d13114f632498009a5c79b/src/crypto/crypto.cpp)
- [Monero deterministic account generation](https://github.com/monero-project/monero/blob/87f8b6d02269d88b09d13114f632498009a5c79b/src/cryptonote_basic/account.cpp)

## Build

Requirements:

- C99 compiler
- `make`
- Unix-like `/dev/urandom` when using `--random`

Build:

```bash
make
```

The binary is written to:

```text
build/monero_seed_words
```

Clean build artifacts:

```bash
make clean
```

## Usage

```bash
./build/monero_seed_words [--allow-invalid-key] [--integer] <hex-integer>
./build/monero_seed_words [--allow-invalid-key] --raw-key <64-hex-character-raw-key>
./build/monero_seed_words --random
./build/monero_seed_words --reverse [--allow-invalid-key] <25-word-seed>
./build/monero_seed_words --reverse-raw [--allow-invalid-key] <25-word-seed>
./build/monero_seed_words --self-test
```

## Examples

### Invalid integer zero

```bash
./build/monero_seed_words 0
```

This now exits unsuccessfully because zero is not a usable private spend key. To encode the exact zero bytes deliberately:

```bash
./build/monero_seed_words --allow-invalid-key 0
```

Mnemonic output:

```text
abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey
```

Warnings explaining the zero scalar are written to standard error.

### Small integer

```bash
./build/monero_seed_words 1f3ac8
```

Output:

```text
renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey
```

### Raw key equivalent

```bash
./build/monero_seed_words --raw-key c83a1f0000000000000000000000000000000000000000000000000000000000
```

Output:

```text
renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey
```

### Reverse to integer hex

```bash
./build/monero_seed_words --reverse "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
1f3ac8
```

### Reverse to raw key hex

```bash
./build/monero_seed_words --reverse-raw "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
c83a1f0000000000000000000000000000000000000000000000000000000000
```

## Integer Mode vs Raw Key Mode

The distinction is byte order.

Default integer mode interprets input as a normal hexadecimal integer:

```text
1f3ac8
```

Then stores it as a 32-byte little-endian Monero key:

```text
c8 3a 1f 00 00 00 00 00 ...
```

Raw key mode skips that integer-to-little-endian conversion and uses the bytes exactly as supplied.

Therefore, these two commands are equivalent:

```bash
./build/monero_seed_words 1f3ac8
```

```bash
./build/monero_seed_words --raw-key c83a1f0000000000000000000000000000000000000000000000000000000000
```

## Reverse Word Input

Reverse mode accepts either:

- full Monero English words, or
- exact 3-letter Monero English prefixes

For example, this full-word seed:

```text
renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey
```

can also be supplied as:

```text
ren len len abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb abb
```

The checksum word is verified during reverse decoding.

## Self-Test

Run the built-in C self-test:

```bash
./build/monero_seed_words --self-test
```

Expected output:

```text
self-test: ok
```

Run the Python test suite:

```bash
python3 test.py
```

The Python test suite checks:

- integer mode forward and reverse
- raw key mode forward and reverse
- equivalence between integer mode and raw key mode
- known zero seed
- known nonzero seed
- leading-zero integer inputs
- scalar boundary cases at zero, `l-1`, `l`, `l+1`, and `2^256-1`
- forward and reverse invalid-key rejection plus explicit `--allow-invalid-key` behavior
- `--random` output validity and round-trip decoding
- rejection cases
- deterministic random 256-bit exact-byte cases, using the override when non-canonical

For less verbose Python test output:

```bash
python3 test.py --no-chunk-details
```

## Wordlist

`stuff/src_mnemonics_english_h.txt` is taken from Monero's upstream English legacy mnemonic wordlist:

[src/mnemonics/english.h](https://github.com/monero-project/monero/blob/539012f5b4bc5918aa872c4873ad5654cc685d6a/src/mnemonics/english.h)

The generated `english.h` used by the C program contains:

```c
#define MONERO_ENGLISH_WORD_COUNT 1626u
#define MONERO_ENGLISH_PREFIX_LENGTH 3u
static const char *const monero_english_words[MONERO_ENGLISH_WORD_COUNT] = { ... };
```

## Notes

This is not BIP-39.

Monero legacy mnemonic seeds use Monero's own Electrum-style word encoding, not the 2048-word BIP-39 wordlist.

A legacy Monero seed is encoded as:

```text
32 bytes -> 24 data words -> 1 checksum word -> 25 total words
```

The mnemonic encoding is a reversible representation of 32 bytes. A valid checksum only proves that the words decode consistently; it does **not** prove that those bytes are a valid nonzero canonical private scalar.

The checksum word is one of the first 24 words, selected by a CRC32 checksum over the 3-letter prefixes of the 24 data words.
