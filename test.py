#!/usr/bin/env python3

import argparse
import binascii
import random
import re
import shlex
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent

DEFAULT_BIN = ROOT / "build" / "monero_seed_words"
DEFAULT_WORDLIST = ROOT / "english.h"

SEED_BYTES = 32
HEX_SEED_CHARS = 64
MONERO_LEGACY_DATA_WORDS = 24
MONERO_LEGACY_TOTAL_WORDS = 25
MAX_UINT256 = (1 << 256) - 1
ED25519_SUBGROUP_ORDER = (
    (1 << 252) + 27742317777372353535851937790883648493
)
MAX_PRIVATE_SPEND_KEY = ED25519_SUBGROUP_ORDER - 1

LINE = "=" * 100
SUBLINE = "-" * 100


@dataclass
class CommandResult:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str


def section(title: str) -> None:
    print()
    print(LINE)
    print(title)
    print(LINE)


def subsection(title: str) -> None:
    print()
    print(SUBLINE)
    print(title)
    print(SUBLINE)


def detail(key: str, value: object, indent: int = 2) -> None:
    prefix = " " * indent
    text = str(value)

    if "\n" in text:
        print(f"{prefix}{key}:")
        for line in text.splitlines():
            print(f"{prefix}  {line}")
    else:
        print(f"{prefix}{key}: {text}")


def fail(message: str) -> None:
    print()
    print("!" * 100)
    print("FAIL")
    print("!" * 100)
    print(message)
    raise SystemExit(1)


def pass_msg(message: str) -> None:
    print(f"  PASS: {message}")


def printable_output(text: str) -> str:
    if text == "":
        return "<empty>"
    return text.rstrip("\n")


def check_equal(label: str, expected: str, actual: str) -> None:
    print()
    detail(f"CHECK: {label}", "")
    detail("expected", expected, indent=4)
    detail("actual", actual, indent=4)

    if expected != actual:
        fail(
            f"mismatch for {label}\n"
            f"expected: {expected}\n"
            f"actual:   {actual}"
        )

    detail("result", "OK", indent=4)


def check_contains(label: str, expected_fragment: str, actual: str) -> None:
    print()
    detail(f"CHECK: {label}", "")
    detail("expected fragment", expected_fragment, indent=4)
    detail("actual", printable_output(actual), indent=4)

    if expected_fragment not in actual:
        fail(
            f"missing expected fragment for {label}\n"
            f"expected fragment: {expected_fragment}\n"
            f"actual: {actual}"
        )

    detail("result", "OK", indent=4)


def run_cmd(args: list[str], label: str, expect_success: bool = True) -> CommandResult:
    normalized_args = [str(arg) for arg in args]

    subsection(f"COMMAND: {label}")
    detail("cwd", ROOT)
    detail("argv", shlex.join(normalized_args))

    proc = subprocess.run(
        normalized_args,
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )

    result = CommandResult(
        args=normalized_args,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )

    detail("return code", result.returncode)
    detail("stdout", printable_output(result.stdout))
    detail("stderr", printable_output(result.stderr))

    if expect_success and result.returncode != 0:
        fail(
            "expected command to succeed, but it failed\n"
            f"command: {shlex.join(normalized_args)}\n"
            f"return code: {result.returncode}\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )

    if not expect_success and result.returncode == 0:
        fail(
            "expected command to fail, but it succeeded\n"
            f"command: {shlex.join(normalized_args)}\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )

    if expect_success:
        detail("expected status", "success")
    else:
        detail("expected status", "failure")

    return result


def stdout_line(result: CommandResult) -> str:
    return result.stdout.strip()


def build_project(bin_path: Path) -> None:
    section("BUILD")

    run_cmd(["make"], label="build project with make", expect_success=True)

    detail("expected binary path", bin_path)

    if not bin_path.exists():
        fail(f"expected binary does not exist after build: {bin_path}")

    if not bin_path.is_file():
        fail(f"expected binary path is not a file: {bin_path}")

    pass_msg("binary exists")


def c_unescape(s: str) -> str:
    return bytes(s, "utf-8").decode("unicode_escape")


def extract_macro_int(text: str, name: str) -> int | None:
    pattern = r"#\s*define\s+" + re.escape(name) + r"\s+([0-9]+)[uUlL]*"
    match = re.search(pattern, text)

    if not match:
        return None

    return int(match.group(1), 10)


def extract_wordlist(wordlist_path: Path) -> tuple[list[str], int]:
    section("WORDLIST EXTRACTION")

    detail("wordlist path", wordlist_path)

    if not wordlist_path.exists():
        fail(f"missing wordlist header: {wordlist_path}")

    text = wordlist_path.read_text(encoding="utf-8")

    macro_word_count = extract_macro_int(text, "MONERO_ENGLISH_WORD_COUNT")
    macro_prefix_length = extract_macro_int(text, "MONERO_ENGLISH_PREFIX_LENGTH")

    detail("MONERO_ENGLISH_WORD_COUNT macro", macro_word_count)
    detail("MONERO_ENGLISH_PREFIX_LENGTH macro", macro_prefix_length)

    if macro_word_count is None:
        fail("english.h does not define MONERO_ENGLISH_WORD_COUNT")

    if macro_prefix_length is None:
        fail("english.h does not define MONERO_ENGLISH_PREFIX_LENGTH")

    array_match = re.search(
        r"monero_english_words\s*\[[^\]]+\]\s*=\s*\{(.*?)\};",
        text,
        flags=re.DOTALL,
    )

    if not array_match:
        fail("could not find monero_english_words array in english.h")

    body = array_match.group(1)
    raw_words = re.findall(r'"((?:\\.|[^"\\])*)"', body)
    words = [c_unescape(word) for word in raw_words]

    detail("words found in array", len(words))
    detail("first 10 words", ", ".join(words[:10]))
    detail("last 10 words", ", ".join(words[-10:]))

    if len(words) != macro_word_count:
        fail(
            "word count mismatch\n"
            f"macro says: {macro_word_count}\n"
            f"array has:  {len(words)}"
        )

    if macro_word_count != 1626:
        fail(f"expected Monero English wordlist length 1626, got {macro_word_count}")

    if macro_prefix_length != 3:
        fail(f"expected Monero English prefix length 3, got {macro_prefix_length}")

    word_counts = Counter(words)
    duplicate_words = sorted(word for word, count in word_counts.items() if count > 1)

    detail("duplicate full words", duplicate_words if duplicate_words else "<none>")

    if duplicate_words:
        fail(f"wordlist contains duplicate full words: {duplicate_words[:10]}")

    prefix_counts = Counter(word[:macro_prefix_length] for word in words)
    duplicate_prefixes = sorted(prefix for prefix, count in prefix_counts.items() if count > 1)

    detail("duplicate 3-letter prefixes", duplicate_prefixes if duplicate_prefixes else "<none>")

    if duplicate_prefixes:
        fail(f"wordlist contains duplicate prefixes: {duplicate_prefixes[:10]}")

    for index, word in enumerate(words):
        if not word.isascii() or not word.islower() or not word.isalpha():
            fail(f"wordlist entry {index} is not lowercase ASCII alpha: {word!r}")

    pass_msg("wordlist structure is valid")

    return words, macro_prefix_length


def grouped_hex_bytes(raw_hex: str) -> str:
    return " ".join(raw_hex[i : i + 2] for i in range(0, len(raw_hex), 2))


def canonical_int_hex(n: int) -> str:
    if not (0 <= n <= MAX_UINT256):
        fail(f"integer outside uint256 range: {n}")

    if n == 0:
        return "0"

    return format(n, "x")


def int_to_raw_key_hex(n: int) -> str:
    if not (0 <= n <= MAX_UINT256):
        fail(f"integer outside uint256 range: {n}")

    return n.to_bytes(SEED_BYTES, byteorder="little").hex()


def raw_key_hex_to_int_hex(raw_hex: str) -> str:
    n = int.from_bytes(bytes.fromhex(raw_hex), byteorder="little")
    return canonical_int_hex(n)


def is_valid_private_spend_key_int(n: int) -> bool:
    return 1 <= n < ED25519_SUBGROUP_ORDER


def is_valid_private_spend_key_raw(raw_hex: str) -> bool:
    raw = bytes.fromhex(raw_hex)

    if len(raw) != SEED_BYTES:
        return False

    return is_valid_private_spend_key_int(
        int.from_bytes(raw, byteorder="little")
    )


def reference_checksum_details(
    data_word_indices: list[int],
    words: list[str],
    prefix_length: int,
) -> tuple[str, int, int, str]:
    data_words = [words[index] for index in data_word_indices]
    checksum_input = "".join(word[:prefix_length] for word in data_words)
    checksum = binascii.crc32(checksum_input.encode("utf-8")) & 0xFFFFFFFF
    checksum_position = checksum % MONERO_LEGACY_DATA_WORDS
    checksum_word = data_words[checksum_position]

    return checksum_input, checksum, checksum_position, checksum_word


def reference_raw_hex_to_seed(
    raw_hex: str,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
    label: str,
) -> str:
    subsection(f"REFERENCE FORWARD ENCODER: {label}")

    detail("raw hex", raw_hex)
    detail("raw bytes", grouped_hex_bytes(raw_hex))

    data = bytes.fromhex(raw_hex)

    if len(data) != SEED_BYTES:
        fail(f"reference encoder expected exactly {SEED_BYTES} bytes, got {len(data)}")

    n = len(words)
    out_words: list[str] = []
    out_indices: list[int] = []

    for chunk_number, offset in enumerate(range(0, SEED_BYTES, 4)):
        chunk = data[offset : offset + 4]
        x = int.from_bytes(chunk, byteorder="little")

        w1 = x % n
        w2 = ((x // n) + w1) % n
        w3 = (((x // n) // n) + w2) % n

        out_indices.extend([w1, w2, w3])
        out_words.extend([words[w1], words[w2], words[w3]])

        if show_chunk_details:
            print()
            detail(f"chunk {chunk_number}", "")
            detail("byte offset", offset, indent=4)
            detail("chunk bytes", grouped_hex_bytes(chunk.hex()), indent=4)
            detail("little-endian uint32 decimal", x, indent=4)
            detail("little-endian uint32 hex", f"0x{x:08x}", indent=4)
            detail("word index 1", w1, indent=4)
            detail("word 1", words[w1], indent=4)
            detail("word index 2", w2, indent=4)
            detail("word 2", words[w2], indent=4)
            detail("word index 3", w3, indent=4)
            detail("word 3", words[w3], indent=4)

    checksum_input, checksum, checksum_position, checksum_word = reference_checksum_details(
        out_indices,
        words,
        prefix_length,
    )

    out_words.append(checksum_word)

    detail("24 data word indices", " ".join(str(i) for i in out_indices))
    detail("checksum input prefixes", checksum_input)
    detail("crc32 checksum decimal", checksum)
    detail("crc32 checksum hex", f"0x{checksum:08x}")
    detail("checksum position among first 24 words", checksum_position)
    detail("checksum word", checksum_word)

    seed = " ".join(out_words)

    detail("reference 25-word seed", seed)

    return seed


def build_prefix_index(words: list[str], prefix_length: int) -> dict[str, int]:
    prefix_map: dict[str, int] = {}

    for index, word in enumerate(words):
        prefix = word[:prefix_length].lower()

        if prefix in prefix_map:
            fail(f"duplicate prefix in wordlist: {prefix}")

        prefix_map[prefix] = index

    return prefix_map


def reference_seed_to_raw_hex(
    seed: str,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
    label: str,
) -> str:
    subsection(f"REFERENCE REVERSE DECODER: {label}")

    detail("seed", seed)

    tokens = seed.split()
    detail("word count", len(tokens))

    if len(tokens) != MONERO_LEGACY_TOTAL_WORDS:
        fail(f"reference reverse expected exactly 25 words, got {len(tokens)}")

    prefix_map = build_prefix_index(words, prefix_length)

    indices: list[int] = []

    for position, token in enumerate(tokens):
        prefix = token[:prefix_length].lower()

        if len(prefix) < prefix_length:
            fail(f"word {position} is too short to contain a {prefix_length}-letter prefix: {token!r}")

        if prefix not in prefix_map:
            fail(f"word {position} has unknown prefix: {prefix!r}")

        index = prefix_map[prefix]
        indices.append(index)

        detail(
            f"word {position}",
            f"token={token}, prefix={prefix}, index={index}, full_word={words[index]}",
        )

    checksum_input, checksum, checksum_position, checksum_word = reference_checksum_details(
        indices[:MONERO_LEGACY_DATA_WORDS],
        words,
        prefix_length,
    )

    expected_checksum_index = indices[checksum_position]
    actual_checksum_index = indices[MONERO_LEGACY_DATA_WORDS]

    detail("checksum input prefixes", checksum_input)
    detail("crc32 checksum decimal", checksum)
    detail("crc32 checksum hex", f"0x{checksum:08x}")
    detail("checksum position among first 24 words", checksum_position)
    detail("expected checksum word index", expected_checksum_index)
    detail("expected checksum word", words[expected_checksum_index])
    detail("actual checksum word index", actual_checksum_index)
    detail("actual checksum word", words[actual_checksum_index])

    if actual_checksum_index != expected_checksum_index:
        fail(
            "reference reverse checksum mismatch\n"
            f"expected checksum word: {words[expected_checksum_index]}\n"
            f"actual checksum word:   {words[actual_checksum_index]}"
        )

    n = len(words)
    decoded = bytearray()

    for triple_number in range(MONERO_LEGACY_DATA_WORDS // 3):
        w1 = indices[triple_number * 3]
        w2 = indices[triple_number * 3 + 1]
        w3 = indices[triple_number * 3 + 2]

        d1 = (n - w1 + w2) % n
        d2 = (n - w2 + w3) % n
        value = w1 + n * d1 + n * n * d2

        if value > 0xFFFFFFFF:
            fail(f"decoded triplet {triple_number} exceeds uint32: {value}")

        chunk = value.to_bytes(4, byteorder="little")
        decoded.extend(chunk)

        if show_chunk_details:
            print()
            detail(f"reverse chunk {triple_number}", "")
            detail("word index 1", w1, indent=4)
            detail("word 1", words[w1], indent=4)
            detail("word index 2", w2, indent=4)
            detail("word 2", words[w2], indent=4)
            detail("word index 3", w3, indent=4)
            detail("word 3", words[w3], indent=4)
            detail("decoded uint32 decimal", value, indent=4)
            detail("decoded uint32 hex", f"0x{value:08x}", indent=4)
            detail("decoded little-endian bytes", grouped_hex_bytes(chunk.hex()), indent=4)

    raw_hex = decoded.hex()

    detail("reference decoded raw hex", raw_hex)
    detail("reference decoded raw bytes", grouped_hex_bytes(raw_hex))
    detail("reference decoded canonical integer hex", raw_key_hex_to_int_hex(raw_hex))

    return raw_hex


def test_program_self_test(bin_path: Path) -> None:
    section("PROGRAM BUILT-IN SELF-TEST")

    result = run_cmd(
        [str(bin_path), "--self-test"],
        label="program --self-test",
        expect_success=True,
    )

    check_equal("program self-test stdout", "self-test: ok", stdout_line(result))

    pass_msg("program self-test passed")


def test_known_zero_seed(
    bin_path: Path,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
) -> None:
    section("KNOWN TEST: ZERO RAW KEY")

    raw_hex = "00" * SEED_BYTES
    expected_seed = " ".join([words[0]] * MONERO_LEGACY_TOTAL_WORDS)

    detail("raw hex", raw_hex)
    detail("expected word[0]", words[0])
    detail("expected seed", expected_seed)

    reference_seed = reference_raw_hex_to_seed(
        raw_hex,
        words,
        prefix_length,
        show_chunk_details,
        label="known zero raw key",
    )

    check_equal("zero raw-key reference seed equals all word[0]", expected_seed, reference_seed)

    actual_seed = stdout_line(
        run_cmd(
            [str(bin_path), "--allow-invalid-key", "--raw-key", raw_hex],
            label="forward --raw-key zero with explicit invalid-key override",
            expect_success=True,
        )
    )

    check_equal("zero raw-key program seed", expected_seed, actual_seed)

    decoded_raw_reference = reference_seed_to_raw_hex(
        actual_seed,
        words,
        prefix_length,
        show_chunk_details,
        label="known zero seed",
    )

    check_equal("zero seed reference reverse raw", raw_hex, decoded_raw_reference)

    reversed_raw = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse-raw", "--allow-invalid-key", actual_seed],
            label="program --reverse-raw zero seed with explicit invalid-key override",
            expect_success=True,
        )
    )

    reversed_integer = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse", "--allow-invalid-key", actual_seed],
            label="program --reverse zero seed with explicit invalid-key override",
            expect_success=True,
        )
    )

    check_equal("zero seed program reverse raw", raw_hex, reversed_raw)
    check_equal("zero seed program reverse integer", "0", reversed_integer)

    pass_msg("known zero raw-key forward/backward")


def test_known_nonzero_raw_seed(
    bin_path: Path,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
) -> None:
    section("KNOWN TEST: NONZERO RAW KEY")

    raw_hex = "c83a1f0000000000000000000000000000000000000000000000000000000000"
    expected_integer_hex = "1f3ac8"

    detail("known raw hex", raw_hex)
    detail("raw bytes", grouped_hex_bytes(raw_hex))
    detail("expected canonical integer hex", expected_integer_hex)

    expected_seed = reference_raw_hex_to_seed(
        raw_hex,
        words,
        prefix_length,
        show_chunk_details,
        label="known nonzero raw key",
    )

    actual_seed = stdout_line(
        run_cmd(
            [str(bin_path), "--raw-key", raw_hex],
            label="forward --raw-key known nonzero",
            expect_success=True,
        )
    )

    check_equal("known nonzero raw-key program seed", expected_seed, actual_seed)

    decoded_raw_reference = reference_seed_to_raw_hex(
        actual_seed,
        words,
        prefix_length,
        show_chunk_details,
        label="known nonzero seed",
    )

    check_equal("known nonzero seed reference reverse raw", raw_hex, decoded_raw_reference)

    reversed_raw = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse-raw", actual_seed],
            label="program --reverse-raw known nonzero seed",
            expect_success=True,
        )
    )

    reversed_integer = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse", actual_seed],
            label="program --reverse known nonzero seed",
            expect_success=True,
        )
    )

    check_equal("known nonzero seed program reverse raw", raw_hex, reversed_raw)
    check_equal("known nonzero seed program reverse integer", expected_integer_hex, reversed_integer)

    pass_msg("known nonzero raw-key forward/backward")


def test_integer_raw_equivalence_case(
    bin_path: Path,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
    case_number: int,
    case_name: str,
    n: int,
) -> None:
    section(f"INTEGER/RAW EQUIVALENCE CASE {case_number}: {case_name}")

    int_hex = canonical_int_hex(n)
    raw_hex = int_to_raw_key_hex(n)
    big_endian_32_byte_hex = n.to_bytes(SEED_BYTES, byteorder="big").hex()
    is_valid_key = is_valid_private_spend_key_int(n)
    override_args = [] if is_valid_key else ["--allow-invalid-key"]

    detail("integer decimal", n)
    detail("integer bit length", n.bit_length())
    detail("canonical integer hex", int_hex)
    detail("32-byte big-endian integer hex", big_endian_32_byte_hex)
    detail("Monero raw key hex, little-endian", raw_hex)
    detail("Monero raw key bytes", grouped_hex_bytes(raw_hex))
    detail("valid nonzero canonical private spend key", is_valid_key)
    detail("forward override arguments", override_args if override_args else "<none>")

    expected_seed = reference_raw_hex_to_seed(
        raw_hex,
        words,
        prefix_length,
        show_chunk_details,
        label=f"case {case_number}: {case_name}",
    )

    decoded_raw_reference = reference_seed_to_raw_hex(
        expected_seed,
        words,
        prefix_length,
        show_chunk_details,
        label=f"case {case_number}: {case_name}",
    )

    check_equal("reference forward/reverse raw hex", raw_hex, decoded_raw_reference)

    seed_from_default_integer = stdout_line(
        run_cmd(
            [str(bin_path), *override_args, int_hex],
            label=f"case {case_number} forward default integer",
            expect_success=True,
        )
    )

    seed_from_explicit_integer = stdout_line(
        run_cmd(
            [str(bin_path), *override_args, "--integer", int_hex],
            label=f"case {case_number} forward --integer",
            expect_success=True,
        )
    )

    seed_from_raw = stdout_line(
        run_cmd(
            [str(bin_path), *override_args, "--raw-key", raw_hex],
            label=f"case {case_number} forward --raw-key",
            expect_success=True,
        )
    )

    check_equal("default integer seed vs reference", expected_seed, seed_from_default_integer)
    check_equal("explicit --integer seed vs reference", expected_seed, seed_from_explicit_integer)
    check_equal("--raw-key seed vs reference", expected_seed, seed_from_raw)
    check_equal("default integer seed vs explicit integer seed", seed_from_default_integer, seed_from_explicit_integer)
    check_equal("integer seed vs raw-key seed", seed_from_default_integer, seed_from_raw)

    reversed_integer_quoted = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse", *override_args, seed_from_default_integer],
            label=f"case {case_number} reverse quoted seed -> integer",
            expect_success=True,
        )
    )

    reversed_integer_split = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse", *override_args, *seed_from_default_integer.split()],
            label=f"case {case_number} reverse split words -> integer",
            expect_success=True,
        )
    )

    reversed_raw_quoted = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse-raw", *override_args, seed_from_default_integer],
            label=f"case {case_number} reverse quoted seed -> raw key",
            expect_success=True,
        )
    )

    reversed_raw_split = stdout_line(
        run_cmd(
            [str(bin_path), "--reverse-raw", *override_args, *seed_from_default_integer.split()],
            label=f"case {case_number} reverse split words -> raw key",
            expect_success=True,
        )
    )

    check_equal("quoted --reverse integer", int_hex, reversed_integer_quoted)
    check_equal("split-word --reverse integer", int_hex, reversed_integer_split)
    check_equal("quoted --reverse-raw raw key", raw_hex, reversed_raw_quoted)
    check_equal("split-word --reverse-raw raw key", raw_hex, reversed_raw_split)

    pass_msg(f"integer/raw equivalence case {case_number} passed")


def test_integer_raw_equivalence(
    bin_path: Path,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
    random_count: int,
    random_seed: int,
) -> None:
    section("INTEGER/RAW FORWARD AND BACKWARD EQUIVALENCE")

    fixed_values = [
        ("zero", 0),
        ("one", 1),
        ("fifteen", 15),
        ("sixteen", 16),
        ("one byte max", 255),
        ("one byte plus one", 256),
        ("known small nonzero 0x1f3ac8", 0x1F3AC8),
        ("uint32 max", 0xFFFFFFFF),
        ("uint32 max plus one", 0x100000000),
        ("mixed 60-bit value", 0x123456789ABCDEF),
        ("Ed25519 subgroup order minus one", MAX_PRIVATE_SPEND_KEY),
        ("Ed25519 subgroup order", ED25519_SUBGROUP_ORDER),
        ("uint256 max", MAX_UINT256),
    ]

    detail("fixed case count", len(fixed_values))
    detail("random case count", random_count)
    detail("random seed decimal", random_seed)
    detail("random seed hex", hex(random_seed))

    rng = random.Random(random_seed)

    cases: list[tuple[str, int]] = list(fixed_values)

    for i in range(random_count):
        cases.append((f"deterministic random uint256 #{i}", rng.getrandbits(256)))

    for case_number, (case_name, n) in enumerate(cases, start=1):
        test_integer_raw_equivalence_case(
            bin_path=bin_path,
            words=words,
            prefix_length=prefix_length,
            show_chunk_details=show_chunk_details,
            case_number=case_number,
            case_name=case_name,
            n=n,
        )

    pass_msg("all integer/raw equivalence cases passed")


def test_leading_zero_integer_forms(bin_path: Path) -> None:
    section("LEADING-ZERO INTEGER FORM TESTS")

    cases = [
        ("0000", "0"),
        ("0x0000", "0"),
        ("00000001", "1"),
        ("0X00000001", "1"),
        ("00000000000000000000000000000000000000000000000000000000001f3ac8", "1f3ac8"),
        ("0x00000000000000000000000000000000000000000000000000000000001f3ac8", "1f3ac8"),
    ]

    for index, (given, expected_canonical) in enumerate(cases, start=1):
        subsection(f"LEADING-ZERO CASE {index}")

        value = int(given, 16)
        override_args = (
            [] if is_valid_private_spend_key_int(value)
            else ["--allow-invalid-key"]
        )

        detail("input", given)
        detail("expected canonical integer hex after reverse", expected_canonical)
        detail("forward override arguments", override_args if override_args else "<none>")

        seed = stdout_line(
            run_cmd(
                [str(bin_path), *override_args, given],
                label=f"leading-zero case {index} forward",
                expect_success=True,
            )
        )

        reversed_integer = stdout_line(
            run_cmd(
                [str(bin_path), "--reverse", *override_args, seed],
                label=f"leading-zero case {index} reverse",
                expect_success=True,
            )
        )

        check_equal(f"leading-zero case {index} canonical reverse", expected_canonical, reversed_integer)

    pass_msg("leading-zero integer forms passed")


def expect_rejection(bin_path: Path, args: list[str], label: str) -> None:
    result = run_cmd(
        [str(bin_path), *args],
        label=label,
        expect_success=False,
    )

    detail("confirmed rejection stdout", printable_output(result.stdout))
    detail("confirmed rejection stderr", printable_output(result.stderr))


def test_private_spend_key_validation(
    bin_path: Path,
    words: list[str],
    prefix_length: int,
    show_chunk_details: bool,
) -> None:
    section("PRIVATE SPEND KEY SCALAR VALIDATION")

    valid_cases = [
        ("smallest valid scalar", 1),
        ("largest valid scalar l-1", MAX_PRIVATE_SPEND_KEY),
    ]

    for label, value in valid_cases:
        subsection(f"VALID BOUNDARY: {label}")
        int_hex = canonical_int_hex(value)
        raw_hex = int_to_raw_key_hex(value)

        integer_result = run_cmd(
            [str(bin_path), int_hex],
            label=f"accept {label} in integer mode",
            expect_success=True,
        )
        raw_result = run_cmd(
            [str(bin_path), "--raw-key", raw_hex],
            label=f"accept {label} in raw-key mode",
            expect_success=True,
        )

        check_equal(
            f"{label}: integer and raw-key modes agree",
            stdout_line(integer_result),
            stdout_line(raw_result),
        )

    invalid_cases = [
        ("zero", 0),
        ("exactly l", ED25519_SUBGROUP_ORDER),
        ("l+1", ED25519_SUBGROUP_ORDER + 1),
        ("uint256 maximum", MAX_UINT256),
    ]

    for label, value in invalid_cases:
        subsection(f"INVALID BOUNDARY: {label}")
        int_hex = canonical_int_hex(value)
        raw_hex = int_to_raw_key_hex(value)
        expected_seed = reference_raw_hex_to_seed(
            raw_hex,
            words,
            prefix_length,
            show_chunk_details,
            label=f"forced invalid scalar: {label}",
        )

        rejected_integer = run_cmd(
            [str(bin_path), int_hex],
            label=f"reject {label} in default integer mode",
            expect_success=False,
        )
        rejected_raw = run_cmd(
            [str(bin_path), "--raw-key", raw_hex],
            label=f"reject {label} in default raw-key mode",
            expect_success=False,
        )

        check_equal(f"{label}: rejected integer stdout is empty", "", rejected_integer.stdout)
        check_equal(f"{label}: rejected raw-key stdout is empty", "", rejected_raw.stdout)
        check_contains(
            f"{label}: integer rejection explains refusal",
            "refusing to generate a mnemonic from the invalid key",
            rejected_integer.stderr,
        )
        check_contains(
            f"{label}: raw-key rejection explains override",
            "use --allow-invalid-key",
            rejected_raw.stderr,
        )

        forced_integer = run_cmd(
            [str(bin_path), "--allow-invalid-key", int_hex],
            label=f"force {label} in integer mode",
            expect_success=True,
        )
        forced_raw = run_cmd(
            [str(bin_path), "--raw-key", "--allow-invalid-key", raw_hex],
            label=f"force {label} in raw-key mode with reversed option order",
            expect_success=True,
        )

        check_equal(
            f"{label}: forced integer output matches exact-byte reference",
            expected_seed,
            stdout_line(forced_integer),
        )
        check_equal(
            f"{label}: forced raw-key output matches exact-byte reference",
            expected_seed,
            stdout_line(forced_raw),
        )
        check_contains(
            f"{label}: forced mode emits warning",
            "--allow-invalid-key was specified",
            forced_integer.stderr,
        )

        rejected_reverse = run_cmd(
            [str(bin_path), "--reverse-raw", expected_seed],
            label=f"reject decoded {label} without reverse override",
            expect_success=False,
        )
        check_equal(
            f"{label}: rejected reverse stdout is empty",
            "",
            rejected_reverse.stdout,
        )
        check_contains(
            f"{label}: reverse rejection explains override placement",
            "place --allow-invalid-key after the reverse mode",
            rejected_reverse.stderr,
        )

        forced_reverse = run_cmd(
            [str(bin_path), "--reverse-raw", "--allow-invalid-key", expected_seed],
            label=f"decode {label} with explicit reverse override",
            expect_success=True,
        )
        check_equal(
            f"{label}: forced reverse preserves exact bytes",
            raw_hex,
            stdout_line(forced_reverse),
        )

    pass_msg("private spend key scalar validation and override behavior passed")


def test_random_generation(bin_path: Path) -> None:
    section("RANDOM VALID PRIVATE SPEND KEY GENERATION")

    generated = run_cmd(
        [str(bin_path), "--random"],
        label="generate random valid private spend key mnemonic",
        expect_success=True,
    )
    seed = stdout_line(generated)
    seed_words = seed.split()

    check_equal("random mnemonic word count", str(MONERO_LEGACY_TOTAL_WORDS), str(len(seed_words)))
    check_equal("random generation stderr", "", generated.stderr)

    reversed_raw = run_cmd(
        [str(bin_path), "--reverse-raw", seed],
        label="decode random mnemonic to raw private spend key",
        expect_success=True,
    )
    raw_hex = stdout_line(reversed_raw)

    check_equal("random raw key hex length", str(HEX_SEED_CHARS), str(len(raw_hex)))
    if not is_valid_private_spend_key_raw(raw_hex):
        fail(f"--random produced a non-canonical or zero scalar: {raw_hex}")

    detail("random scalar validity", "1 <= scalar < l")
    pass_msg("random generation produced a valid nonzero canonical scalar")


def test_rejection_cases(bin_path: Path, words: list[str]) -> None:
    section("REJECTION CASES")

    oversized_uint256 = "1" + ("0" * 64)

    rejection_cases = [
        ([], "no arguments"),
        ([""], "empty integer argument"),
        (["g"], "non-hex integer"),
        (["-1"], "negative-looking integer"),
        ([oversized_uint256], "integer equal to 2^256, too large"),
        (["--raw-key", "1f3ac8"], "raw-key too short"),
        (["--raw-key", "zz" * SEED_BYTES], "raw-key non-hex"),
        (["--raw-key", "00" * (SEED_BYTES + 1)], "raw-key too long"),
        (["--random", "extra"], "random mode with an extra argument"),
        (["--integer", "--raw-key", "1"], "conflicting forward modes"),
        (["--allow-invalid-key", "--allow-invalid-key", "1"], "duplicate invalid-key override"),
    ]

    for args, label in rejection_cases:
        expect_rejection(bin_path, args, label)

    zero_seed_words = [words[0]] * MONERO_LEGACY_TOTAL_WORDS

    too_few_words = zero_seed_words[:-1]
    too_many_words = zero_seed_words + [words[0]]
    bad_checksum_words = zero_seed_words[:]
    bad_checksum_words[-1] = words[1]
    unknown_word_words = zero_seed_words[:]
    unknown_word_words[3] = "notaword"

    reverse_rejection_cases = [
        (["--reverse", *too_few_words], "reverse too few words"),
        (["--reverse", *too_many_words], "reverse too many words"),
        (["--reverse", *bad_checksum_words], "reverse invalid checksum"),
        (["--reverse", *unknown_word_words], "reverse unknown word"),
        (["--reverse-raw", *too_few_words], "reverse-raw too few words"),
        (["--reverse-raw", *bad_checksum_words], "reverse-raw invalid checksum"),
    ]

    for args, label in reverse_rejection_cases:
        expect_rejection(bin_path, args, label)

    pass_msg("all rejection cases rejected as expected")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verbose test suite for monero_seed_words."
    )

    parser.add_argument(
        "--bin",
        default=str(DEFAULT_BIN),
        help=f"Path to compiled binary. Default: {DEFAULT_BIN}",
    )

    parser.add_argument(
        "--wordlist",
        default=str(DEFAULT_WORDLIST),
        help=f"Path to generated english.h. Default: {DEFAULT_WORDLIST}",
    )

    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Do not run make before testing.",
    )

    parser.add_argument(
        "--random-count",
        type=int,
        default=10,
        help="Number of deterministic random uint256 cases to test. Default: 10.",
    )

    parser.add_argument(
        "--random-seed",
        default="0x4d4f4e45524f",
        help="Seed for deterministic random tests. Parsed with int(..., 0).",
    )

    parser.add_argument(
        "--no-chunk-details",
        action="store_true",
        help="Suppress per-4-byte chunk reference encoder/decoder details.",
    )

    return parser.parse_args()


def main() -> int:
    args = parse_args()

    bin_path = Path(args.bin).expanduser().resolve()
    wordlist_path = Path(args.wordlist).expanduser().resolve()

    random_seed = int(args.random_seed, 0)
    show_chunk_details = not args.no_chunk_details

    section("TEST CONFIGURATION")
    detail("project root", ROOT)
    detail("binary path", bin_path)
    detail("wordlist path", wordlist_path)
    detail("run make before tests", not args.no_build)
    detail("random count", args.random_count)
    detail("random seed", f"{random_seed} / {hex(random_seed)}")
    detail("show per-chunk reference details", show_chunk_details)

    if args.random_count < 0:
        fail("--random-count must be non-negative")

    if not args.no_build:
        build_project(bin_path)
    else:
        section("BUILD")
        detail("skipped", "--no-build was provided")

        if not bin_path.exists():
            fail(f"--no-build was provided, but binary does not exist: {bin_path}")

    words, prefix_length = extract_wordlist(wordlist_path)

    test_program_self_test(bin_path)

    test_known_zero_seed(
        bin_path=bin_path,
        words=words,
        prefix_length=prefix_length,
        show_chunk_details=show_chunk_details,
    )

    test_known_nonzero_raw_seed(
        bin_path=bin_path,
        words=words,
        prefix_length=prefix_length,
        show_chunk_details=show_chunk_details,
    )

    test_integer_raw_equivalence(
        bin_path=bin_path,
        words=words,
        prefix_length=prefix_length,
        show_chunk_details=show_chunk_details,
        random_count=args.random_count,
        random_seed=random_seed,
    )

    test_leading_zero_integer_forms(bin_path)

    test_private_spend_key_validation(
        bin_path=bin_path,
        words=words,
        prefix_length=prefix_length,
        show_chunk_details=show_chunk_details,
    )

    test_random_generation(bin_path)

    test_rejection_cases(bin_path, words)

    section("FINAL RESULT")
    print("ALL TESTS PASSED")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
