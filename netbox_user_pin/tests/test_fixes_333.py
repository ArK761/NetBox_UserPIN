"""3.3.3: the hourly counting of wrong numbers, a rule switched on again, line breaks in names, the address field."""
from datetime import timedelta
from unittest import mock

from django.core import mail
from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone

from netbox_user_pin import areachanges, areas, guests, service

from . import test_mail_rules as rules_tests
from . import test_security_332 as sign_in_tests
from .test_pin import admin_login

MAIL, PIN = rules_tests.MAIL, sign_in_tests.PIN


class HourlyCountTest(sign_in_tests.NumberSignInTest):
    for _name in [n for n in dir(sign_in_tests.NumberSignInTest) if n.startswith('test_')]:
        locals()[_name] = None
    del _name

    def count(self):
        return cache.get(guests._ip_key('127.0.0.1', 'count'))

    def test_typing_errors_do_not_add_up_over_the_day(self):
        with override_settings(EMAIL=MAIL):
            mail.outbox.clear()
            for hour in range(20):  # one mistyped number every hour
                with mock.patch.object(guests, '_window', return_value=100 + hour):
                    self.sign_in(f'TYPO{hour}', PIN)
                    self.assertEqual(self.count(), 1)
        self.assertFalse(self.waits())
        self.assertEqual(mail.outbox, [])

    def test_within_one_hour_they_do(self):
        for i in range(5):
            self.sign_in(f'TYPO{i}', PIN)
        self.assertTrue(self.waits())

    def test_forgiving_in_the_next_hour_takes_nothing_from_the_others(self):
        self.person('N1')
        self.sign_in('N1', 'wrong-wrong-1')
        with mock.patch.object(guests, '_window', return_value=2):
            self.sign_in('TYPO', PIN)
            self.assertEqual(self.sign_in('N1', PIN).status_code, 302)
            self.assertEqual(self.count(), 1)

    def test_a_running_wait_goes_on_over_the_full_hour(self):
        for i in range(5):
            self.sign_in(f'TYPO{i}', PIN)
        with mock.patch.object(guests, '_window', return_value=2):
            self.assertContains(self.sign_in('TYPO9', PIN), 'Wait')

    def test_the_count_is_never_zero_or_less(self):
        key = guests._ip_key('127.0.0.1', 'count')
        cache.set(key, -1, 60)
        self.assertEqual(guests._count_up(key), 1)

    def test_the_form_is_unlocked_after_the_wait_and_not_sent_again(self):
        for i in range(5):
            page = self.sign_in(f'TYPO{i}', PIN)
        self.assertContains(page, 'id="pause"')
        self.assertNotContains(page, 'location.reload')

    def test_the_address_field_says_whether_it_is_set(self):
        admin_login(self.client, self.keeper)
        url = '/plugins/user-pin/guests/'
        page = self.client.get(url)
        self.assertContains(page, 'Address not set yet')
        self.assertContains(page, 'value="http://testserver"')  # offered, saved only by the button
        self.assertEqual(service.get_settings().mail_base_url, '')
        page = self.client.post(url, {'action': 'mail-base', 'mail_base_url': 'http://testserver'}, follow=True)
        self.assertContains(page, 'now leads to http://testserver')
        self.assertContains(page, 'Address set')
        page = self.client.post(url, {'action': 'mail-base', 'mail_base_url': ''}, follow=True)
        self.assertContains(page, 'No address is set')
        self.assertContains(page, 'Address not set yet')


class RuleSwitchedOnAgainTest(rules_tests.MailRuleTest):
    for _name in [n for n in dir(rules_tests.MailRuleTest) if n.startswith('test_')]:
        locals()[_name] = None
    del _name

    def save(self, rule=None, active=True):
        return areas.save_mail_rule(self.group, self.keeper, rule.pk if rule else '', 'Suhrn', 'a@example.com',
                                    ['create', 'update'], active, mode='summary', every=5)

    def test_what_happened_while_the_rule_was_off_is_not_sent(self):
        rule = self.save()
        type(rule).objects.filter(pk=rule.pk).update(last_sent=timezone.now() - timedelta(days=14))
        self.save(rule, active=False)
        self.change(name='WHILE-OFF')
        rule = self.save(rule, active=True)
        self.assertIsNone(rule.last_sent)
        with override_settings(EMAIL=MAIL):
            mail.outbox.clear()
            areachanges.report_rule_mails()
            areachanges.report_rule_mails(force=True)
        self.assertEqual(mail.outbox, [])

    def test_saving_a_running_rule_keeps_what_piled_up(self):
        rule = self.save()
        since = timezone.now() - timedelta(minutes=3)
        type(rule).objects.filter(pk=rule.pk).update(last_sent=since)
        self.assertEqual(self.save(rule).last_sent, since)

    def test_a_line_break_in_the_name_does_not_stop_the_mail(self):
        self.rule(events=('create',))
        change = self.change(action='create', name='T1\r\nBcc: x@example.com')
        self.assertEqual(guests.change_headline('X001', change), 'X001 : created Tenant – T1 Bcc: x@example.com')
        with override_settings(EMAIL=MAIL):
            mail.outbox.clear()
            self.send(change)
            self.assertTrue(service.send_user_mail(self.keeper, 'A\nB', 'text'))
        self.assertEqual(len(mail.outbox), 2)
        self.assertNotIn('\n', mail.outbox[0].subject)
        self.assertEqual(sorted(mail.outbox[0].to), ['a@example.com', 'b@example.com'])
        self.assertIn('A B', mail.outbox[1].subject)
