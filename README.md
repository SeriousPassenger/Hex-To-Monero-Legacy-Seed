# Hex-To-Monero-Legacy-Seed

**C99 utility for converting hexadecimal integers or raw 32-byte Monero key values to and from Monero legacy 25-word mnemonic seeds.**

This project implements Monero's legacy mnemonic encoding format:

- 32 bytes / 256 bits of data
- 24 data words
- 1 checksum word
- Monero English wordlist with 1626 words
- 3-letter unique word prefixes

## Input Range

In default mode, the input is interpreted as a hexadecimal integer `n`:

```text
0 <= n < 2^256
```

The integer is encoded into Monero's 32-byte little-endian private-key representation, then converted into a legacy 25-word Monero mnemonic.

Use `0` for the integer zero. Empty input is rejected.

Values greater than or equal to `2^256` cannot be represented exactly by a single legacy 25-word Monero seed and are rejected.

## Modes

### Default integer mode

Treats the input as a mathematical hexadecimal integer.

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

This mode requires exactly 64 hex characters and preserves byte order exactly.

```bash
./build/monero_seed_words --raw-key c83a1f0000000000000000000000000000000000000000000000000000000000
```

### Reverse mode

Decodes a 25-word Monero legacy seed and prints the canonical integer hex.

```bash
./build/monero_seed_words --reverse "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
1f3ac8
```

### Reverse raw mode

Decodes a 25-word Monero legacy seed and prints the raw 64-character Monero key/seed hex.

```bash
./build/monero_seed_words --reverse-raw "renting lending lending abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey"
```

Output:

```text
c83a1f0000000000000000000000000000000000000000000000000000000000
```

## Build

Requirements:

- C99 compiler
- `make`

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
./build/monero_seed_words [--integer] <hex-integer>
./build/monero_seed_words --raw-key <64-hex-character-raw-key>
./build/monero_seed_words --reverse <25-word-seed>
./build/monero_seed_words --reverse-raw <25-word-seed>
./build/monero_seed_words --self-test
```

## Examples

### Integer zero

```bash
./build/monero_seed_words 0
```

Output:

```text
abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey abbey
```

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
- rejection cases
- deterministic random 256-bit test cases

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

The checksum word is one of the first 24 words, selected by a CRC32 checksum over the 3-letter prefixes of the 24 data words.
