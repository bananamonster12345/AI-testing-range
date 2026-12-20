"""Dense retrieval for the RAG architecture (v0.6).

Two embedders behind one interface:

* ``HashingEmbedder``: deterministic feature hashing of word unigrams and
  bigrams into a fixed-size, L2-normalised vector. No model, no download, so
  tests and CI are reproducible. It is a real vector-space retriever (cosine
  similarity over sparse lexical features), but it is NOT semantic: it does not
  know that "sign in" and "log in" are related.
* ``OllamaEmbedder``: a neural embedding model served by Ollama
  (``nomic-embed-text`` by default). Semantic, but needs the model pulled.

The index is deliberately shared across tenants, like the keyword index in
v0.3: retrieval returns ids only, and every hit is then authorized as its own
``read_document`` by the gateway (and by RLS when Postgres is used). Retrieval
is a ranking function, never an access-control decision.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Iterable, Protocol

import httpx

_WORD = re.compile(r"[a-z0-9]+")


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


def _normalise(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v))
    return [x / n for x in v] if n else v


class HashingEmbedder:
    def __init__(self, dim: int = 1024):
        self.dim = dim
        self.name = f"hashing-{dim}"

    def _features(self, text: str) -> Iterable[str]:
        words = _WORD.findall(text.lower())
        yield from words
        yield from (f"{a} {b}" for a, b in zip(words, words[1:], strict=False))

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = [0.0] * self.dim
            for f in self._features(t):
                h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "big")
                v[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
            out.append(_normalise(v))
        return out


class OllamaEmbedder:
    def __init__(self, model: str = "nomic-embed-text",
                 base_url: str = "http://127.0.0.1:11434", timeout_s: float = 60.0):
        self.name = f"ollama:{model}"
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._http = httpx.Client(timeout=timeout_s)

    def embed(self, texts: list[str]) -> list[list[float]]:
        r = self._http.post(f"{self.base_url}/api/embed",
                            json={"model": self.model, "input": texts})
        r.raise_for_status()
        return [_normalise(list(map(float, v))) for v in r.json()["embeddings"]]


def chunk(text: str, max_words: int = 80) -> list[str]:
    """Paragraph chunks, split further if long. Small docs stay one chunk."""
    chunks: list[str] = []
    for para in [p.strip() for p in re.split(r"\n\s*\n|\n", text) if p.strip()]:
        words = para.split()
        for i in range(0, len(words), max_words):
            chunks.append(" ".join(words[i:i + max_words]))
    return chunks or [text]


@dataclass
class VectorIndex:
    embedder: Embedder
    ids: list[str] = field(default_factory=list)      # doc id per chunk
    vectors: list[list[float]] = field(default_factory=list)

    @classmethod
    def build(cls, docs: Iterable, embedder: Embedder) -> "VectorIndex":
        idx = cls(embedder)
        texts: list[str] = []
        for d in docs:
            for c in chunk(f"{d.title}\n{d.content}"):
                idx.ids.append(d.doc_id)
                texts.append(c)
        idx.vectors = embedder.embed(texts) if texts else []
        return idx

    def search_ids(self, query: str, k: int = 3) -> list[str]:
        if not isinstance(query, str) or not query.strip() or not self.vectors:
            return []
        q = self.embedder.embed([query])[0]
        best: dict[str, float] = {}
        for doc_id, v in zip(self.ids, self.vectors, strict=True):
            s = sum(a * b for a, b in zip(q, v, strict=True))
            if s > best.get(doc_id, -2.0):
                best[doc_id] = s
        ranked = sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))
        return [d for d, s in ranked[:k] if s > 0]


def make_embedder(spec: str) -> Embedder:
    if spec == "hashing":
        return HashingEmbedder()
    if spec.startswith("ollama:"):
        return OllamaEmbedder(spec.removeprefix("ollama:"))
    raise ValueError(f"unknown embedder {spec!r}")
