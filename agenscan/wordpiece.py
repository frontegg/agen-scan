"""Pure-Python BERT uncased WordPiece: BertNormalizer, BertPreTokenizer and WordPiece (D2, stdlib only).

It gives the same ids as the Hugging Face `tokenizers` library for the tokenizer.json of the local
model, so the local model needs numpy only. It reads tokenizer.json from bytes (the loader hashes the
bytes first) and refuses any other tokenizer kind.

The character classes come from `unicodedata`, so the Unicode version of the Python running the scan
decides them (3.11 = Unicode 14.0, 3.12 = 15.0, 3.13 = 15.1), and ids can differ between Python versions.
Measured with Python 3.12 and tokenizers 0.23.3, every code point c in "A{c}B {c} X{c}": 568 of 1,112,064
give other ids (Python categories Mn 419, Po 117, Cf 20, Ps 4, Pe 4, Pd 2, So 1, Mc 1). The examples
looked at were added in Unicode 11.0 to 15.0 (U+07FD, U+061D, U+0890, U+11F00). The synthetic and CUAD
texts give 0 mismatches.
"""
from __future__ import annotations

import json
import re
import unicodedata

_CACHE_LIMIT = 200_000


def _is_control(ch: str) -> bool:
    if ch in "\t\n\r":
        return False
    # As the Rust BertNormalizer: Cc, Cf, Cs and Co. Unassigned code points (Cn) stay.
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co")


def _is_whitespace(ch: str) -> bool:
    return ch in " \t\n\r" or unicodedata.category(ch) == "Zs"


def _is_punctuation(ch: str) -> bool:
    cp = ord(ch)
    if 33 <= cp <= 47 or 58 <= cp <= 64 or 91 <= cp <= 96 or 123 <= cp <= 126:
        return True
    return unicodedata.category(ch).startswith("P")


def _is_cjk(cp: int) -> bool:
    return (0x4E00 <= cp <= 0x9FFF or 0x3400 <= cp <= 0x4DBF or 0x20000 <= cp <= 0x2A6DF
            or 0x2A700 <= cp <= 0x2B73F or 0x2B740 <= cp <= 0x2B81F or 0x2B920 <= cp <= 0x2CEAF
            or 0xF900 <= cp <= 0xFAFF or 0x2F800 <= cp <= 0x2FA1F)  # 0x2B920, not 0x2B820: as Rust


def _piece(ch: str) -> tuple[str, bool]:
    """A non-ASCII character → (its normalized characters before the Mn filter, whether one is a combining mark)."""
    cp = ord(ch)
    if cp == 0xFFFD or _is_control(ch):
        return "", False
    if _is_whitespace(ch):
        return " ", False
    piece = unicodedata.normalize("NFD", ch.lower())
    if _is_cjk(cp):
        piece = " " + piece + " "
    return piece, any(unicodedata.combining(c) for c in piece)


_PIECES: dict[str, tuple[str, bool]] = {}


def _expect(value, want, what: str) -> None:
    if value != want:
        raise ValueError(f"tokenizer.json: {what} must be {want!r}, got {value!r}")


class WordPiece:
    """`encode(text)` → token ids (no special tokens added). Unknown words give `unk_id`."""

    def __init__(self, tokenizer_json: bytes):
        doc = json.loads(tokenizer_json)
        model = doc.get("model") or {}
        normalizer = doc.get("normalizer") or {}
        _expect(model.get("type"), "WordPiece", "model.type")
        _expect((doc.get("pre_tokenizer") or {}).get("type"), "BertPreTokenizer", "pre_tokenizer.type")
        _expect(normalizer.get("type"), "BertNormalizer", "normalizer.type")
        _expect(normalizer.get("lowercase"), True, "normalizer.lowercase")
        _expect(normalizer.get("clean_text"), True, "normalizer.clean_text")
        _expect(normalizer.get("handle_chinese_chars"), True, "normalizer.handle_chinese_chars")
        if normalizer.get("strip_accents") not in (None, True):
            raise ValueError("tokenizer.json: normalizer.strip_accents must be null or true")
        vocab = model.get("vocab")
        if not isinstance(vocab, dict) or not all(isinstance(i, int) for i in vocab.values()):
            raise ValueError("tokenizer.json: model.vocab must map tokens to integer ids")
        self.vocab: dict[str, int] = vocab
        if model.get("unk_token") not in vocab:
            raise ValueError(f"tokenizer.json: unk_token {model.get('unk_token')!r} is not in the vocabulary")
        self.unk_id: int = vocab[model["unk_token"]]
        self.prefix: str = model.get("continuing_subword_prefix", "##")
        self.max_chars: int = int(model.get("max_input_chars_per_word", 100))
        self._cache: dict[str, list[int]] = {}
        # Added tokens ([PAD] [UNK] [CLS] [SEP] [MASK]) match on the raw text first, longest first.
        added = {t["content"]: int(t["id"]) for t in doc.get("added_tokens") or []}
        self._added = added
        pattern = "|".join(re.escape(t) for t in sorted(added, key=len, reverse=True))
        self._added_re = re.compile(pattern) if added else None

    @staticmethod
    def _normalize(text: str) -> tuple[str, list[int]]:
        """The normalized text, and for each of its characters the index of the input character it comes from.

        One character at a time, as Rust: str.lower() would apply the Final_Sigma rule (Σ → ς). NFD
        decomposes each character alone; the canonical order of combining marks is then made over the whole
        text (a stable sort of each run of marks by combining class), so the result is NFD of the whole text.
        The origins always ascend: a sorted run of marks keeps the origins of its places.
        """
        chars: list[str] = []
        origins: list[int] = []
        reorder = False
        for index, ch in enumerate(text):
            if ch < "\x80":
                if ch in " \t\n\r":
                    chars.append(" ")
                elif " " < ch < "\x7f":  # other ASCII controls are removed
                    chars.append(ch.lower())
                else:
                    continue
                origins.append(index)
                continue
            hit = _PIECES.get(ch)
            if hit is None:
                hit = _piece(ch)
                if len(_PIECES) < _CACHE_LIMIT:
                    _PIECES[ch] = hit
            piece, marks = hit
            if piece:
                chars.extend(piece)
                origins.extend([index] * len(piece))
                reorder = reorder or marks
        i, n = 0, len(chars)
        while reorder and i < n:  # canonical order across characters
            if unicodedata.combining(chars[i]) == 0:
                i += 1
                continue
            j = i
            while j < n and unicodedata.combining(chars[j]) != 0:
                j += 1
            if j - i > 1:
                run = sorted(zip(chars[i:j], origins[i:j]), key=lambda pair: unicodedata.combining(pair[0]))
                chars[i:j] = [c for c, _ in run]
                origins[i:j] = sorted(origins[i:j])  # the run keeps its places: origins stay ascending
            i = j
        keep = [k for k, c in enumerate(chars) if c < "\x80" or unicodedata.category(c) != "Mn"]
        return "".join(chars[k] for k in keep), [origins[k] for k in keep]

    @staticmethod
    def _pretokenize(text: str) -> list[tuple[int, int]]:
        """The (start, end) of each word of the normalized text: split on whitespace, then around punctuation."""
        words = []
        start, n = 0, len(text)
        while start < n:
            if text[start].isspace():  # as str.split()
                start += 1
                continue
            end = start
            while end < n and not text[end].isspace():
                end += 1
            current = start
            for k in range(start, end):
                if _is_punctuation(text[k]):
                    if current < k:
                        words.append((current, k))
                    words.append((k, k + 1))
                    current = k + 1
            if current < end:
                words.append((current, end))
            start = end
        return words

    def _word_ids(self, word: str) -> list[int]:
        if len(word) > self.max_chars:
            # Not cached: a long word is always [UNK], and keeping its text would hold memory for nothing.
            return [self.unk_id]
        hit = self._cache.get(word)
        if hit is not None:
            return hit
        ids, start, n = [], 0, len(word)
        while start < n:
            end, found = n, None
            while start < end:
                piece = word[start:end] if start == 0 else self.prefix + word[start:end]
                if piece in self.vocab:
                    found = self.vocab[piece]
                    break
                end -= 1
            if found is None:
                ids = [self.unk_id]
                break
            ids.append(found)
            start = end
        if len(self._cache) < _CACHE_LIMIT:
            self._cache[word] = ids
        return ids

    def _encode_plain(self, text: str, base: int, out: list) -> None:
        norm, origins = self._normalize(text)
        for start, end in self._pretokenize(norm):
            span_start, span_end = base + origins[start], base + origins[end - 1] + 1
            for token in self._word_ids(norm[start:end]):
                out.append((token, span_start, span_end))

    def encode_spans(self, text: str) -> list[tuple[int, int, int]]:
        """(id, start, end) per token: `text[start:end]` holds the word (or added token) the id comes from.

        The tokens of one word share its span. `encode()` is this without the spans: one code path."""
        out: list[tuple[int, int, int]] = []
        if self._added_re is None:
            self._encode_plain(text, 0, out)
            return out
        pos = 0
        for match in self._added_re.finditer(text):
            self._encode_plain(text[pos:match.start()], pos, out)
            out.append((self._added[match.group()], match.start(), match.end()))
            pos = match.end()
        self._encode_plain(text[pos:], pos, out)
        return out

    def encode(self, text: str) -> list[int]:
        return [token for token, _, _ in self.encode_spans(text)]
