import unittest
from datetime import datetime, timedelta, timezone

from core.verification_risk import (
    RiskAssessment, is_recent_server_member, require_recent_member_review,
)


NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


class RecentMemberReviewTests(unittest.TestCase):
    def test_exact_three_days_and_both_sides(self):
        for age in (timedelta(0), timedelta(days=2), timedelta(days=3)):
            self.assertTrue(is_recent_server_member(NOW - age, now=NOW))
        self.assertFalse(is_recent_server_member(
            NOW - timedelta(days=3, microseconds=1), now=NOW,
        ))

    def test_missing_date_does_not_force_review(self):
        self.assertFalse(is_recent_server_member(None, now=NOW))

    def test_timezone_and_naive_date_handled(self):
        joined = (NOW - timedelta(days=3)).astimezone(timezone(timedelta(hours=-3)))
        self.assertTrue(is_recent_server_member(joined, now=NOW))
        self.assertTrue(is_recent_server_member(joined.astimezone(timezone.utc).replace(tzinfo=None), now=NOW))

    def test_review_preserves_score_and_evidence_for_all_decisions(self):
        for decision, score in (('approved', 5), ('review', 35), ('rejected', 90)):
            original = RiskAssessment(score, 'low' if score == 5 else 'high', decision,
                                      None if score == 5 else 999, ('Motivo previo',), 2)
            result = require_recent_member_review(original, NOW - timedelta(days=1), now=NOW)
            self.assertEqual(result.decision, 'review')
            self.assertEqual(result.score, original.score)
            self.assertEqual(result.level, original.level)
            self.assertEqual(result.possible_main_user_id, original.possible_main_user_id)
            self.assertEqual(result.related_user_count, 2)
            self.assertIn('Motivo previo', result.reasons)
            self.assertIn('ultimos 3 dias', result.reasons[-1])
            self.assertEqual(result, require_recent_member_review(result, NOW, now=NOW))

    def test_older_members_keep_their_original_decision(self):
        original = RiskAssessment(0, 'low', 'approved', None, (), 0)
        for joined in (None, NOW - timedelta(days=4)):
            self.assertIs(require_recent_member_review(original, joined, now=NOW), original)
