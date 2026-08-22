"""Small shared algorithms used by multiple checks."""
from __future__ import annotations


def levenshtein(a: str, b: str) -> int:
    """Minimum number of single-character edits (insert/delete/substitute) to turn a into b.

    Classic dynamic-programming implementation: build a table where cell (i, j)
    holds the edit distance between a[:i] and b[:j], then read the final answer
    out of the bottom-right corner.
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        curr_row = [i] + [0] * len(b)
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            curr_row[j] = min(
                prev_row[j] + 1,        # deletion
                curr_row[j - 1] + 1,    # insertion
                prev_row[j - 1] + cost, # substitution
            )
        prev_row = curr_row

    return prev_row[-1]
