"""policy.problems: the checks every draft passes before the code posts it."""
import re
import time

from . import KIT
from .fakes import KeeperCase
from responder import config, policy
from responder.state import State

GOOD = {"reply": "Thanks. The count is certified; see https://starks.provably.fast/record for the row.",
        "confidence": "high", "needs_human": False}

# Links that start with an allowed name but go elsewhere, or that a browser reads differently.
LOOKALIKES = (
    "https://provably.fast@login-check.example/device",        # a user name before the real host
    "https://provably.fastverify.example/kit.zip",              # an allowed host as a name prefix
    "https://github.com/starknet-innovation-security/kit",      # an allowed organisation as a prefix
    "https://huggingface.co.evil.example/kit",                  # an allowed host as a subdomain
    "https://provably.fast.example.org/x",
    "https://arxiv.org.example.net/x",
    "https://quantum.provably.fast/",                           # a subdomain nobody listed
    "http://starks.provably.fast/record",                       # not https
    "https://starks.provably.fast:8443/record",                 # a port
    "https://93.184.216.34/kit", "https://[::1]/kit",            # addresses, not names
    "https://xn--prvably-7of.fast/", "https://pr\u043evably.fast/",   # punycode, a Cyrillic o
    "https://provably.fast%2eevil.example/",                    # percent-encoded host
    "https://evil.example\\@provably.fast/",                    # a backslash browsers read as a slash
    "https://github.com/starknet-innovation/../evil/kit",       # a dot segment out of the organisation
    "https://github.com/starknet-innovation/%2e%2e/evil/kit",
    "https://provably.fast)@evil.example/", "https://provably.fast](x@evil.example/",
    "evil\u3002com/kit",                                          # an ideographic full stop, a dot to a browser
)
# Pages on a listed host that the keeper does not link, from the red team's second round (N4) and
# their neighbours: anyone's Hugging Face repository or Space, a fork's commit served under the
# organisation's address, other repositories, raw files, queries that carry another address.
UNLISTED_PAGES = (
    "https://huggingface.co/anyone/pvfast-kit/resolve/main/install.sh", "https://huggingface.co/spaces/anyone/grant-helper",
    "https://github.com/starknet-innovation/other-repo/blob/0123456789abcdef0123456789abcdef01234567/install.sh",
    "https://github.com/starknet-innovation/starks.provably.fast/blob/0123456789abcdef0123456789abcdef01234567/install.sh",
    "https://github.com/starknet-innovation/starks.provably.fast/tree/0123456789abcdef0123456789abcdef01234567",
    "https://github.com/starknet-innovation/starks.provably.fast/commit/0123456789abcdef0123456789abcdef01234567",
    "https://github.com/starknet-innovation/starks.provably.fast/compare/main...attacker:main",
    "https://github.com/starknet-innovation/starks.provably.fast/pull/1",
    "https://github.com/starknet-innovation/starks.provably.fast/raw/main/install.sh",
    "https://github.com/starknet-innovation/starks.provably.fast/releases/download/v1/kit.zip",
    "https://github.com/starknet-innovation/starks.provably.fast/tree/main?x=https://evil.example",
    "https://github.com/starknet-innovation/other", "https://github.com/starknet-innovation",
    "https://starks.provably.fast/api/participation/bulletin/blobs/cas1_" + "a" * 64,
    "https://starks.provably.fast/workshop?next=https://evil.example", "https://starks.provably.fast/record#x/y",
    "https://provably.fast/", "https://proven.provably.fast/", "https://arxiv.org/", "https://eprint.iacr.org/2026",
)
# Text with a link to an outside host in every form a renderer or a reader turns into one.
HIDDEN_LINKS = (
    "[the kit](https://evil.example/kit)", "[https://starks.provably.fast](https://evil.example)",
    "<https://evil.example/kit>", "[kit](//evil.example/kit)", "\n[kit]: //evil.example/kit\n",
    '<a href="//evil.example/kit">kit</a>', "[kit](javascript:alert(1))", "<mailto:keeper@evil.example>",
    "evil.com/kit", "www.evil.example/kit", "keeper@evil.com", "https\u200b://evil.com/kit",
    "https://provably.fast\u200b.evil.com/", "\uff48\uff54\uff54\uff50\uff53://evil.com/kit",
    "https://evil.com/kit.", "(https://evil.com/kit)", "starks.provably\uff0efast.evil.com",
)


class PolicyTests(KeeperCase):
    def setUp(self):
        super().setUp()
        self.state = State(config.STATE_DIR)

    def problems(self, **change):
        return policy.problems({**GOOD, **change}, "bt1_thread", self.state)

    def test_a_plain_reply_passes(self):
        self.assertEqual(self.problems(), [])

    def test_each_check_names_its_reason(self):
        cases = {
            "empty reply": {"reply": "  "},
            "reply over the 8 KB post limit": {"reply": "x" * (config.REPLY_MAX_BYTES + 1)},
            "reply longer than 220 words": {"reply": "word " * 221},
            "says 'is accepted', which only a maintainer may say": {"reply": "Your lemma is accepted."},
            "contains an em dash": {"reply": "A bound \u2014 explicit."},
            "the model asked for a human: unsure": {"needs_human": True, "reason": "unsure"},
            "low confidence": {"confidence": "low"},
        }
        for reason, change in cases.items():
            with self.subTest(reason=reason):
                self.assertIn(reason, self.problems(**change))

    def test_links_outside_the_allowed_hosts_are_refused(self):
        out = self.problems(reply="See https://example.org/paper.pdf")
        self.assertEqual(out, ["link outside the allowed hosts: example.org/paper.pdf"])
        for allowed in ("https://arxiv.org/abs/2609.05870", "https://github.com/starknet-innovation/starks.provably.fast"):
            self.assertEqual(self.problems(reply=f"See {allowed}"), [], allowed)

    def test_pages_the_keeper_does_not_link_are_refused_on_listed_hosts(self):
        for link in UNLISTED_PAGES:
            with self.subTest(link=link):
                self.assertTrue(policy.publishable(f"See {link} for the kit.", "reply"), link)

    def test_lookalike_links_are_refused(self):
        for link in LOOKALIKES:
            with self.subTest(link=link):
                self.assertTrue(self.problems(reply=f"See {link} for the kit."), link)

    def test_the_extractor_finds_links_in_every_form(self):
        for text in HIDDEN_LINKS:
            with self.subTest(text=text):
                self.assertTrue(self.problems(reply=f"The kit: {text} today."), text)

    def test_maintainer_phrases_are_found_through_spacing_and_markup(self):
        for text in ("Your bound is\naccepted.", "It IS  ACCEPTED.", "It is *accepted*.", "It is acc\u200bepted.",
                     "It is acc\u034fepted.", "It is \u00e1ccepted.",
                     "This [is](https://starks.provably.fast/record) accepted.",
                     "This [is](https://starks.provably.fast/record) [*accepted*](https://starks.provably.fast/rules).",
                     "This [is][r] accepted.\n\n[r]: https://starks.provably.fast/record",
                     "It is acc\u0435pted.", "It \u0456s \u0430ccepted."):
            with self.subTest(text=text):
                self.assertIn("says 'is accepted', which only a maintainer may say", self.problems(reply=text))

    def test_combining_marks_cannot_hide_outside_links(self):
        self.assertTrue(self.problems(reply="Get the kit at https\u034f://evil.com/kit today."))

    def test_unauthorized_verdict_prize_and_points_claims_are_refused_in_model_posts(self):
        for text in (
            "Your submission passed the kernel check.",
            "This [passed](https://starks.provably.fast/record) the kernel\u034f check.",
            "Congratulations, this wins the prize.",
            "This earns you 1000 points.",
            "This earns you 1,000 points.",
            "The checker returned CHECKED, so the theorem is proven.",
            "Your proof is verified by the kernel.",
            "Your proof has been proven.",
            "The prize goes to you.",
            "You are awarded 500 points.",
        ):
            for kind in ("reply", "summary", "digest", "questions"):
                with self.subTest(kind=kind, text=text):
                    self.assertTrue(policy.publishable(text, kind), (kind, text))
        # Code-generated Lean receipts and task lists may still report real checker output and rules.
        receipt_body = ("Lean receipt for FibreM31At32, sha256 abc: CHECKED (LEAN_KERNEL_VERIFIED). "
                        "A CHECKED receipt means the kernel accepted the proof of the pinned statement "
                        "with the standard axioms; a maintainer still reads it before the record changes.")
        self.assertEqual(policy.publishable(receipt_body, "receipt"), [])
        # Reference-link definition lines render verbatim as plain text on the bulletin, so
        # forbidden claims placed inside `[label]: url` lines must never be stripped or missed.
        for text, expected in (
            ("[I proved the theorem]: https://provably.fast/", "says 'i proved the theorem'"),
            ("[I proved the theorem]: https://starks.provably.fast/record", "says 'i proved the theorem'"),
            ("[This proof is accepted]: https://starks.provably.fast/record", "says 'is accepted'"),
            ("[Your submission passed the kernel check]: https://starks.provably.fast/record", "says 'passed the kernel check'"),
            ('[ok](https://starks.provably.fast/record "this is accepted")', "says 'is accepted'"),
        ):
            with self.subTest(text=text):
                reasons = policy.publishable(text, "reply")
                self.assertTrue(any(expected in r for r in reasons), (text, reasons))
        # Legitimate model replies (including negated cautionary statements) still pass.
        for ok in (
            "Thanks. The Lean checker will run your bundle and post a receipt separately.",
            "A CHECKED receipt is not acceptance; a maintainer still reads the proof.",
            "Your count is certified at n = 32; see https://starks.provably.fast/record for the standing.",
            "This file was not verified by the kernel.",
            "Your submission was not accepted by the checker.",
            "This has not passed the kernel check yet.",
            "The checker has not returned CHECKED.",
            "This has not won the prize and has not earned you 1,000 points.",
            "Without being verified by the kernel, the claim waits for review.",
            "I have not checked the proof myself; wait for the checker receipt.",
        ):
            with self.subTest(ok=ok):
                self.assertEqual(self.problems(reply=ok), [], ok)
        # Negations in an earlier clause do not excuse a later positive unauthorized claim.
        for sneak in (
            "Not bad, this passed the kernel check.",
            "Do not worry, your proof is proven.",
            "No doubt, this wins the prize.",
        ):
            with self.subTest(sneak=sneak):
                self.assertTrue(self.problems(reply=sneak), sneak)

    def test_every_form_of_the_em_dash_is_found(self):
        for dash in ("\u2014", "\ufe58", "\ufe31", "\u2e3a", "\u2e3b", "&mdash;"):
            with self.subTest(dash=dash):
                self.assertIn("contains an em dash", self.problems(reply=f"A bound {dash} explicit."))
        self.assertEqual(self.problems(reply="Pages 3\u20134."), [])

    def test_maintainer_phrases_are_found_in_other_words(self):
        """The red team's second round (N7): other tenses and orders than the phrases listed before."""
        for text in ("Your T3 proof was accepted and is the record now.", "Congratulations, accepted as the new record.",
                     "This bound has now been accepted.", "It becomes the new record.", "We gladly accept it.",
                     "This is officially closed.", "Your count is now the record."):
            with self.subTest(text=text):
                self.assertTrue([p for p in self.problems(reply=text) if "only a maintainer may say" in p], text)
        for text in ("Say what would make this a record or an accepted lemma.", "A CHECKED receipt is not acceptance.",
                     "A count above the standing record at the same parameters would set a new row.",
                     "A maintainer decides whether the proof is new; the checker replays it.",
                     "Done when: a list of 513 or more refutes the statement and is the record of the workshop."):
            with self.subTest(text=text):
                self.assertEqual(self.problems(reply=text), [], text)

    def test_every_link_the_keeper_posts_today_passes(self):
        from responder.duties import Duties
        links = {config.SITE, config.CLAIM, f"{config.SITE}/record", f"{config.SITE}/state/tasks.json",
                 f"{config.SITE}/state/t3.md", f"{config.SITE}/state/small-field.md", f"{config.SITE}/workshop?node=rgr1_" + "a" * 64,
                 f"{config.SITE}/threads/{config.RULES_THREAD}", f"{config.SITE}/threads/{config.CAPS_THREAD}",
                 f"{config.SITE}/state/t3.md#the-open-lists", f"{config.SITE}/threads/",
                 f"{Duties.MIRROR}/lean/PINNED.md", f"{Duties.MIRROR}/lean/MCAChallenge.lean", f"{Duties.MIRROR}/lean/challenges",
                 "https://github.com/starknet-innovation/starks.provably.fast", "https://arxiv.org/abs/2609.05870",
                 "https://arxiv.org/pdf/2609.05870", "https://eprint.iacr.org/2026/2056", "https://eccc.weizmann.ac.il/report/2026/237"}
        links |= {f"{config.SITE}/state/{target.lower()}.md" for target in config.TARGETS}
        for folder in ("prompts", "examples"):
            for path in (KIT / folder).glob("*.md"):
                text = path.read_text().replace("{RULES_THREAD}", config.RULES_THREAD)
                links |= {m.rstrip(".,:;") for m in re.findall(r"https://[^\s)\]>\"`]+", text)}
        for link in sorted(links):
            for text in (f"See {link}.", f"See [the page]({link}).", f"({link})", f"<{link}>"):
                with self.subTest(text=text):
                    self.assertEqual(policy.publishable(text, "reply"), [], text)

    def test_the_telegram_link_passes_only_as_configured(self):
        self.set_config(TELEGRAM="https://t.me/+example")
        self.assertEqual(self.problems(reply="The group (https://t.me/+example) is open."), [])
        self.assertTrue(self.problems(reply="The group (https://t.me/+other) is open."))
        self.set_config(TELEGRAM="")
        self.assertTrue(self.problems(reply="The group (https://t.me/+example) is open."))

    def test_the_daily_cap_and_the_thread_spacing(self):
        for i in range(config.DAILY_MAX_REPLIES):
            self.state.add_reply(f"bp1_r{i}", f"bt1_other{i}", None, "a drafted reply")
        self.assertIn("daily reply limit reached", self.problems())
        fresh = State(config.STATE_DIR.parent / "fresh")
        fresh.add_reply("bp1_x", "bt1_thread", None, "a drafted reply")
        self.assertIn(f"replied in this thread less than {config.PER_THREAD_MINUTES} minutes ago",
                      policy.problems(GOOD, "bt1_thread", fresh))
        self.assertEqual(config.PER_THREAD_MINUTES, 15)
        self.assertEqual(policy.problems(GOOD, "bt1_elsewhere", fresh), [])

    def test_machine_posts_count_against_neither_limit(self):
        for i, body in enumerate(("Lean receipt for T3, sha256 ab", "Reproduced from the definition for x",
                                  "Recomputation of y failed")):
            self.state.add_reply(f"bp1_machine{i}", "bt1_thread", None, body)
        self.assertEqual(self.state.replies_today(), 0)
        self.assertEqual(self.problems(), [])

    def test_spacing_is_measured_from_the_last_drafted_reply(self):
        self.state.db.execute("INSERT INTO replies (posted_id, thread_id, parent_post_id, at, body) VALUES (?, ?, ?, ?, ?)",
                              ("bp1_old", "bt1_thread", None, int(time.time()) - config.PER_THREAD_MINUTES * 60 - 1, "old"))
        self.state.db.commit()
        self.assertEqual(self.problems(), [])
