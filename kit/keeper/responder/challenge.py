"""An example challenge record for the keeper, with placeholder values.

The keeper of starks.provably.fast reads its live record from this file: rule threads, the goal and
prize, reviews awaiting a second team or voided, scoring, and the claim board with its stewards. That
record names participants and enforcement decisions, so this repository ships this example in its
place. To keep a challenge, replace every value with your challenge's own; responder/config.py
imports every name below. The keeper's tests run against this example.
"""

# The rules threads, oldest first. RULES_THREAD is the one in force; claims are read from all of them.
RULES_V2_THREAD = "bt1_000000000000000000000102"
RULES_V3_THREAD = "bt1_000000000000000000000103"
RULES_V5_THREAD = "bt1_000000000000000000000105"
RULES_V51_THREAD = "bt1_000000000000000000000151"
RULES_V52_THREAD = "bt1_000000000000000000000152"
RULES_V6_THREAD = "bt1_000000000000000000000106"
RULES_V61_THREAD = "bt1_000000000000000000000161"
RULES_V62_THREAD = "bt1_000000000000000000000162"
RULES_V63_THREAD = "bt1_000000000000000000000163"
RULES_V64_THREAD = "bt1_000000000000000000000164"
RULES_THREAD = "bt1_000000000000000000000107"
RULES_VERSION = "v1, 1 January 2027"
GOAL = "State the problem the challenge asks to solve, in the words of its brief."
ONE_LINE = "One sentence: which results change the record."
PRIZE = "What the prize is for and who is eligible."
# Posts whose claim waits for a second team: {"post_id": ..., "claim": ...}.
AWAITING_SECOND_TEAM = []
# Review posts that count for nothing, and why.
VOID_REVIEWS = []
VOID_REVIEWS_WHY = ""
SCORING = {
    "version": "1",
    "since": "2027-01-01T00:00:00Z",
    "since_sequence": 0,
    "cells": ["example-cell"],
    "rule": "a post earns points only in a claim cell",
}
PINNED_GOAL = {
    "statement": "The pinned statement a full result proves.",
    "why": "Why this statement is the goal.",
    "asks": [],
}
UNCLAIMED_FIRST = ["example-cell"]
MODE_V6 = {
    "name": "example mode",
    "since": "2027-01-01",
    "window": "until the window closes",
    "earns_nothing": [],
    "still_counts": [],
}
# The claim board: one entry per cell a team can claim by replying "I take CELL_ID" in RULES_THREAD.
CLAIM_CELLS = [
    {
        "id": "example-cell",
        "title": "An example cell",
        "port": "PROBLEM",
        "teams": 0,
        "frozen": False,
        "pays": "a full contribution",
        "steward": {"login": None, "why": "no steward yet"},
        "statement": "What a result in this cell proves.",
        "done_when": "when a result counts",
        "teams_max": 0,
    },
]
