#!/usr/bin/env python3

import argparse
import re
import sys
from pathlib import Path


EXPECTED_WORD_COUNT = 1626
DEFAULT_PREFIX_LENGTH = 3


def extract_words_array(text: str) -> str:
    """
    Extracts the initializer body from Monero's:

        static constexpr const char * const words[NWORDS] = { ... };

    Returns only the text inside the braces.
    """

    match = re.search(
        r"\bwords\s*\[\s*NWORDS\s*\]\s*=\s*\{",
        text,
        flags=re.DOTALL,
    )

    if not match:
        raise ValueError("Could not find Monero words[NWORDS] array")

    start = match.end()
    depth = 1
    i = start

    in_string = False
    escaped = False

    while i < len(text):
        ch = text[i]

        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i]

        i += 1

    raise ValueError("Could not find closing brace for words[NWORDS] array")


def decode_c_string_literal(s: str) -> str:
    """
    Decodes simple C-style string escapes if any are present.
    Monero English words are plain ASCII, but this keeps the parser general.
    """

    return bytes(s, "utf-8").decode("unicode_escape")


def extract_words(text: str) -> list[str]:
    body = extract_words_array(text)

    raw_words = re.findall(r'"((?:\\.|[^"\\])*)"', body)
    words = [decode_c_string_literal(word) for word in raw_words]

    if len(words) != EXPECTED_WORD_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_WORD_COUNT} words, found {len(words)}"
        )

    duplicates = sorted({word for word in words if words.count(word) > 1})
    if duplicates:
        raise ValueError(f"Duplicate words found: {', '.join(duplicates[:10])}")

    return words


def extract_prefix_length(text: str) -> int:
    """
    Monero's English legacy wordlist uses unique_prefix_length = 3.
    This tries to read it from the source file, falling back to 3.
    """

    match = re.search(
        r"\bunique_prefix_length\s*=\s*(\d+)",
        text,
    )

    if not match:
        return DEFAULT_PREFIX_LENGTH

    return int(match.group(1))


def c_escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
         .replace('"', '\\"')
         .replace("\n", "\\n")
         .replace("\r", "\\r")
         .replace("\t", "\\t")
    )


def generate_header(words: list[str], prefix_length: int) -> str:
    lines = []

    lines.append("#ifndef MONERO_ENGLISH_WORDS_H")
    lines.append("#define MONERO_ENGLISH_WORDS_H")
    lines.append("")
    lines.append("#include <stddef.h>")
    lines.append("")
    lines.append(f"#define MONERO_ENGLISH_WORD_COUNT {len(words)}u")
    lines.append(f"#define MONERO_ENGLISH_PREFIX_LENGTH {prefix_length}u")
    lines.append("")
    lines.append(
        "static const char *const monero_english_words[MONERO_ENGLISH_WORD_COUNT] = {"
    )

    for word in words:
        lines.append(f'    "{c_escape(word)}",')

    lines.append("};")
    lines.append("")
    lines.append("#endif")
    lines.append("")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a standalone C-compatible Monero English wordlist header "
            "from Monero's original src/mnemonics/english.h."
        )
    )

    parser.add_argument(
        "input",
        help="Path to original Monero src/mnemonics/english.h",
    )

    parser.add_argument(
        "-o",
        "--output",
        default="english.h",
        help="Output header path. Default: english.h",
    )

    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite output file if it already exists",
    )

    args = parser.parse_args()

    input_path = Path(args.input).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()

    if not input_path.exists():
        print(f"error: input file does not exist: {input_path}", file=sys.stderr)
        return 1

    if input_path == output_path:
        print("error: input and output paths must be different", file=sys.stderr)
        return 1

    if output_path.exists() and not args.force:
        print(
            f"error: output file already exists: {output_path}\n"
            f"Use --force to overwrite it.",
            file=sys.stderr,
        )
        return 1

    try:
        text = input_path.read_text(encoding="utf-8")
        words = extract_words(text)
        prefix_length = extract_prefix_length(text)
        header = generate_header(words, prefix_length)
        output_path.write_text(header, encoding="utf-8")
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"wrote {output_path}")
    print(f"words: {len(words)}")
    print(f"prefix length: {prefix_length}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())