# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import datetime
import threading
import time
from typing import FrozenSet, List, Optional
from unittest import TestCase

from ...models import DBID, SourceLocation
from ..filter_predicates import Matches
from ..query_result import IssueQueryResult


def _make_issue(
    issue_id: int,
    *,
    callable_name: str = "module.sub.function1",
    source_names: FrozenSet[str] = frozenset(),
    sink_kinds: FrozenSet[str] = frozenset(),
) -> IssueQueryResult:
    return IssueQueryResult(
        issue_id=DBID(issue_id),
        issue_instance_id=DBID(issue_id),
        run_id=DBID(1),
        code=6016,
        message="test message",
        callable=callable_name,
        status="uncategorized",
        filename="module/sub.py",
        location=SourceLocation(1, 1, 1),
        is_new_issue=False,
        detected_time=datetime.datetime(2020, 1, 1),
        min_trace_length_to_sources=1,
        min_trace_length_to_sinks=1,
        features=frozenset(),
        source_names=source_names,
        source_kinds=frozenset(),
        sink_names=frozenset(),
        sink_kinds=sink_kinds,
        similar_issues=set(),
    )


class MatchesTest(TestCase):
    def test_matches_string_and_set_attributes(self) -> None:
        issue1 = _make_issue(
            1,
            callable_name="module.sub.function1",
            source_names=frozenset({"source_alpha", "source_beta"}),
        )
        issue2 = _make_issue(
            2,
            callable_name="module.other.function2",
            source_names=frozenset({"source_gamma"}),
        )
        issues = [issue1, issue2]

        # String attribute with start-anchored match semantics.
        self.assertEqual(Matches(r".*sub\..*", "callable").apply(issues), [issue1])
        self.assertEqual(Matches(r"module\.", "callable").apply(issues), issues)
        self.assertEqual(Matches(r"sub\.", "callable").apply(issues), [])

        # Set attribute matches when any element matches.
        self.assertEqual(
            Matches(r"source_beta$", "source_names").apply(issues),
            [issue1],
        )
        self.assertEqual(
            Matches(r"source_", "source_names").apply(issues),
            issues,
        )

    def test_redos_pattern_linear_time_main_and_worker_thread(self) -> None:
        adversarial = _make_issue(1, callable_name="a" * 1000 + "!")
        predicate = Matches(r"(\w+)+$", "callable")

        # Main thread.
        start = time.monotonic()
        result = predicate.apply([adversarial])
        elapsed = time.monotonic() - start
        self.assertEqual(result, [])
        self.assertLess(elapsed, 1.0)

        # Worker thread (Flask handles requests in worker threads by default).
        worker_result: List[IssueQueryResult] = []
        worker_elapsed: List[float] = []
        worker_error: List[Optional[BaseException]] = []

        def run_in_worker() -> None:
            try:
                t0 = time.monotonic()
                worker_result.extend(predicate.apply([adversarial]))
                worker_elapsed.append(time.monotonic() - t0)
            except BaseException as exc:  # pragma: no cover
                worker_error.append(exc)

        thread = threading.Thread(target=run_in_worker)
        thread.start()
        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(worker_error, [])
        self.assertEqual(worker_result, [])
        self.assertEqual(len(worker_elapsed), 1)
        self.assertLess(worker_elapsed[0], 1.0)

    def test_max_regex_length(self) -> None:
        exact = "a" * Matches.MAX_REGEX_LENGTH
        self.assertEqual(
            Matches(exact, "callable").apply([_make_issue(1, callable_name=exact)]),
            [_make_issue(1, callable_name=exact)],
        )
        too_long = "a" * (Matches.MAX_REGEX_LENGTH + 1)
        with self.assertRaisesRegex(ValueError, "character limit"):
            Matches(too_long, "callable")

    def test_invalid_and_unsupported_regex(self) -> None:
        # Invalid syntax.
        with self.assertRaisesRegex(ValueError, "invalid regex for callable") as ctx:
            Matches("[unclosed", "callable")
        self.assertNotIn("b'", str(ctx.exception))

        # Backreferences and lookarounds are unsupported by RE2.
        with self.assertRaisesRegex(ValueError, "invalid regex for callable"):
            Matches(r"(a)\1", "callable")
        with self.assertRaisesRegex(ValueError, "invalid regex for source_names"):
            Matches(r"(?=foo)bar", "source_names")
