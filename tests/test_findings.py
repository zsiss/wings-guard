import unittest

from wings_guard.findings import HIDDEN, clean, finding, judge


def stop(_):
    return 'stop'


class Judge(unittest.TestCase):
    def test_nothing_found(self):
        self.assertEqual(judge([], stop), (None, []))

    def test_certain_stops(self):
        self.assertEqual(judge([finding('proxy', 'certain', 'a', 'x')], stop)[0], 'stop')

    def test_one_strong_only_alerts(self):
        self.assertEqual(judge([finding('proxy', 'strong', 'a', 'x')], stop)[0], 'alert')

    def test_two_strong_rules_of_one_category_stop(self):
        found = [finding('proxy', 'strong', 'a', 'x', 'one'), finding('proxy', 'strong', 'b', 'x', 'two')]
        self.assertEqual(judge(found, stop)[0], 'stop')

    def test_one_strong_rule_twice_only_alerts(self):
        found = [finding('proxy', 'strong', 'a', 'x', 'one'), finding('proxy', 'strong', 'b', 'x', 'one')]
        self.assertEqual(judge(found, stop)[0], 'alert')

    def test_strong_rules_of_two_categories_only_alert(self):
        found = [finding('proxy', 'strong', 'a', 'x', 'one'), finding('vpn', 'strong', 'b', 'x', 'two')]
        self.assertEqual(judge(found, stop)[0], 'alert')

    def test_hints_do_nothing(self):
        found = [finding('proxy', 'hint', str(number), 'x') for number in range(9)]
        self.assertIsNone(judge(found, stop)[0])

    def test_ignored_category_does_not_hide_another(self):
        found = [finding('selfbot', 'certain', 'a', 'x'), finding('mining', 'certain', 'b', 'y')]
        verdict, items = judge(found, lambda category: 'ignore' if category == 'selfbot' else 'stop')
        self.assertEqual((verdict, [item['category'] for item in items]), ('stop', ['mining']))

    def test_alert_action_never_stops(self):
        self.assertEqual(judge([finding('vpn', 'certain', 'a', 'x')], lambda _: 'alert')[0], 'alert')

    def test_reason_to_stop_comes_first(self):
        found = [finding('stealer', 'certain', 'a', 'x'), finding('vps', 'certain', 'b', 'y')]
        _, items = judge(found, lambda category: 'stop' if category == 'vps' else 'alert')
        self.assertEqual(items[0]['category'], 'vps')

    def test_same_reason_is_shown_once_with_the_highest_level(self):
        found = [finding('proxy', 'strong', 'a', 'x'), finding('proxy', 'certain', 'a' + HIDDEN, 'y')]
        verdict, items = judge(found, stop)
        self.assertEqual((verdict, len(items)), ('stop', 1))


class Clean(unittest.TestCase):
    def test_control_and_direction_characters(self):
        self.assertEqual(clean('a\nb\u202ec\x1b', 20), 'a?b?c?')

    def test_length(self):
        self.assertEqual(clean('a' * 50, 10), 'a' * 7 + '...')
