"""3.3.2: trying one PIN over many personal numbers slows the computer down, the page does not tell which numbers exist, the
secrets in the e-mails / the audit log, a fixed address for the links in the e-mails, attempts sent at the same time."""
import re
from unittest import mock

from argon2.exceptions import VerifyMismatchError
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.test import Client, SimpleTestCase, override_settings
from django.utils import timezone

from netbox_user_pin import areas, guests, service
from netbox_user_pin.models import PinEvent, PinGuest

from . import test_areas as ta
from .test_pin import GOOD_PIN, admin_login, enable_2fa

User = get_user_model()
PIN = 'Secret-pin-1'
LOGIN = '/plugins/user-pin/pin/'
SAME = 'The personal number or the PIN is not correct'
MAIL = {'SERVER': 'localhost', 'FROM_EMAIL': 'netbox@example.com'}


class NumberSignInTest(ta.AreaTestCase):

    def setUp(self):
        super().setUp()
        from netbox_user_pin.models import AllowedDomain
        cache.clear()
        hour = mock.patch.object(guests, '_window', return_value=1)  # (a full hour must not fall into the middle of a test)
        hour.start()
        self.addCleanup(hour.stop)
        AllowedDomain.objects.create(domain='example.com', verified=timezone.now())
        self.keeper = User.objects.create_superuser('keepz', 'kz@example.com', 'x')
        service.set_pin(self.keeper, GOOD_PIN)
        enable_2fa(self.keeper)
        areas.add_keeper(self.keeper, self.master)
        areas.clear_cache()

    def person(self, number, pin=PIN):
        guest, _token = guests.create(f'Name {number}', f'{number.lower()}@example.com', None, self.keeper,
                                      person_number=number)
        if pin:
            guests.set_pin(guest, pin, first=True)
        return PinGuest.objects.get(pk=guest.pk)

    def sign_in(self, number, pin, client=None, **extra):
        return (client or Client()).post(LOGIN, {'number': number, 'pin': pin}, **extra)

    def waits(self, address='127.0.0.1'):
        return cache.get(guests._ip_key(address)) is not None

    def test_one_pin_over_many_numbers_makes_the_computer_wait(self):
        for i in range(7):
            self.person(f'N{i}', f'Another-{i}-pin')
        self.person('N9')  # the one with the PIN that is tried
        for i in range(5):
            self.assertContains(self.sign_in(f'N{i}', PIN), SAME)
        self.assertTrue(self.waits())
        self.assertContains(self.sign_in('N9', PIN), 'Wait')  # not even the right one goes through now
        self.assertEqual(self.sign_in('N9', PIN, REMOTE_ADDR='10.0.0.9').status_code, 302)  # another computer does

    def test_who_mistypes_the_own_pin_holds_nobody_else_up(self):
        self.person('N1')
        self.person('N2')
        for _i in range(5):
            self.sign_in('N1', 'wrong-wrong-1')
        self.assertFalse(self.waits())
        self.assertContains(self.sign_in('N1', PIN), 'Wait')  # the person waits ...
        self.assertEqual(self.sign_in('N2', PIN).status_code, 302)  # ... the colleague at the same computer does not

    def test_the_right_pin_takes_the_person_out_of_the_count_but_not_the_others(self):
        for i in range(6):
            self.person(f'N{i}')
        for i in range(4):
            self.sign_in(f'N{i}', 'wrong-wrong-1')
        self.assertEqual(cache.get(guests._ip_key('127.0.0.1', 'count')), 4)
        self.assertEqual(self.sign_in('N0', PIN).status_code, 302)
        self.assertEqual(cache.get(guests._ip_key('127.0.0.1', 'count')), 3)
        self.assertEqual(self.sign_in('N5', PIN).status_code, 302)  # was never wrong: forgives nobody
        self.assertEqual(cache.get(guests._ip_key('127.0.0.1', 'count')), 3)

    def test_the_keepers_hear_about_a_full_round(self):
        settings = service.get_settings()
        settings.guest_step_attempts, settings.guest_waits = 2, '1,1'
        settings.save()
        with override_settings(EMAIL=MAIL):
            mail.outbox.clear()
            for i in range(4):
                cache.delete(guests._ip_key('127.0.0.1'))
                self.sign_in(f'NOBODY{i}', PIN)
        self.assertEqual([m.to for m in mail.outbox], [['kz@example.com']])
        self.assertIn('4 different personal numbers', mail.outbox[0].body)

    def steps(self, number):
        """What six wrong attempts with one number look like from outside: (status, the text of the error)."""
        cache.clear()
        result = []
        for _i in range(6):
            page = self.sign_in(number, 'wrong-wrong-1')
            text = re.sub(r'\s+', ' ', re.sub(r'<script.*?</script>|<[^>]+>', ' ', page.content.decode(), flags=re.S))
            result.append((page.status_code, text.replace(number, '#')))
        return result

    def test_an_unknown_a_disabled_and_an_existing_number_look_the_same(self):
        self.person('N1')
        off = self.person('N2')
        guests.revoke(off, self.keeper)
        PinGuest.objects.filter(pk=self.person('N3').pk).update(expires=timezone.now())
        PinGuest.objects.filter(pk=self.person('N4').pk).update(allowed_ips='10.9.9.9')
        self.person('N5', pin=None)
        known = self.steps('N1')
        self.assertIn(SAME, known[0][1])
        self.assertIn('Wait', known[5][1])
        for number in ('NOBODY', 'N2', 'N3', 'N4', 'N5'):
            self.assertEqual(self.steps(number), known, number)

    def test_every_wrong_attempt_costs_exactly_one_pin_check(self):
        self.person('N1')
        guests.revoke(self.person('N2'), self.keeper)
        self.person('N3', pin=None)
        for number in ('N1', 'N2', 'N3', 'NOBODY'):
            cache.clear()
            guests._spend_a_check('warm-up')
            with mock.patch('argon2.PasswordHasher.verify', side_effect=VerifyMismatchError) as verify:
                self.sign_in(number, 'wrong-wrong-1')
            self.assertEqual(verify.call_count, 1, number)

    def test_the_right_pin_still_says_why_the_access_does_not_work(self):
        guests.revoke(self.person('N2'), self.keeper)
        self.assertContains(self.sign_in('N2', PIN), 'temporarily disabled by the administrator keepz', status_code=403)
        PinGuest.objects.filter(pk=self.person('N3').pk).update(expires=timezone.now())
        self.assertContains(self.sign_in('N3', PIN), 'validity of your account ended', status_code=403)
        page = self.sign_in('N2', 'wrong-wrong-1')
        self.assertContains(page, SAME)
        self.assertNotContains(page, 'keepz')

    def test_the_block_after_too_many_wrong_pins_works_as_before(self):
        guest = self.person('N1')
        for _i in range(15):
            PinGuest.objects.filter(pk=guest.pk).update(retry_after=None)
            self.assertContains(self.sign_in('N1', 'wrong-wrong-1'), SAME)
        PinGuest.objects.filter(pk=guest.pk).update(retry_after=None)
        self.assertContains(self.sign_in('N1', 'wrong-wrong-1'), 'blocked after too many wrong PINs', status_code=403)
        self.assertContains(self.sign_in('N1', PIN), 'blocked after too many wrong PINs', status_code=403)

    def test_attempts_sent_at_the_same_time_do_not_slip_past_the_wait_and_the_block(self):
        guest = self.person('N1')
        read_before = PinGuest.objects.select_related('user').get(pk=guest.pk)  # what a parallel request holds
        PinGuest.objects.filter(pk=guest.pk).update(retry_after=timezone.now() + timezone.timedelta(seconds=30))
        self.assertEqual(guests.check_pin(read_before, PIN), 'pause')
        PinGuest.objects.filter(pk=guest.pk).update(retry_after=None, blocked=timezone.now())
        self.assertEqual(guests.check_pin(read_before, PIN), 'locked')
        PinGuest.objects.filter(pk=guest.pk).update(blocked=None)
        self.assertEqual(guests.check_pin(read_before, PIN), 'ok')

    def test_wrong_sign_ins_are_in_the_audit_log(self):
        self.person('N1')
        self.sign_in('NOBODY', PIN)
        self.sign_in('N1', 'wrong-wrong-1')
        self.assertEqual(PinEvent.objects.filter(action='guest_failed').count(), 2)

    # the links in the e-mails

    def forgot(self, host):
        PinGuest.objects.update(reset_sent=None)
        mail.outbox.clear()
        Client().post('/plugins/user-pin/pin/forgot/', {'email': 'n1@example.com'}, HTTP_HOST=host)
        return re.search(r'http\S+', mail.outbox[0].body).group(0)

    @override_settings(EMAIL=MAIL, ALLOWED_HOSTS=['*'])
    def test_a_forged_host_does_not_get_into_the_link_once_the_address_is_fixed(self):
        self.person('N1')
        self.assertTrue(self.forgot('netbox.local').startswith('http://netbox.local/'))  # not set: as before
        areas.set_mail_base_url(self.keeper, 'https://NetBox.example.com/')
        link = self.forgot('evil.example.net')
        self.assertTrue(link.startswith('https://netbox.example.com/plugins/user-pin/guest/reset/'), link)

    def test_only_a_keeper_fixes_the_address_and_only_a_plain_one(self):
        with self.assertRaises(PermissionDenied):
            areas.set_mail_base_url(self.appadmin, 'https://netbox.example.com')
        for wrong in ('netbox.example.com', 'ftp://x.sk', 'https://a@b.sk', 'https://x.sk/path', 'https://x.sk?a=1',
                      'javascript:alert(1)', 'https://', 'https://x.sk:abc', 'https://x y.sk'):
            with self.assertRaises(ValidationError, msg=wrong):
                areas.set_mail_base_url(self.keeper, wrong)
        self.assertEqual(areas.set_mail_base_url(self.keeper, 'http://10.0.0.5:8000'), 'http://10.0.0.5:8000')
        self.assertEqual(areas.set_mail_base_url(self.keeper, ''), '')

    def test_the_page_offers_the_address(self):
        admin_login(self.client, self.keeper)
        page = self.client.get('/plugins/user-pin/guests/')
        self.assertContains(page, 'name="mail_base_url"')
        self.assertContains(page, 'http://testserver')
        self.client.post('/plugins/user-pin/guests/', {'action': 'mail-base', 'mail_base_url': 'https://netbox.example.com'})
        self.assertEqual(service.get_settings().mail_base_url, 'https://netbox.example.com')
        self.assertContains(self.client.get('/plugins/user-pin/guests/'), 'https://netbox.example.com')


class SecretNamesTest(SimpleTestCase):

    def test_names_and_labels_of_secret_fields(self):
        for name, label in (('heslo', ''), ('Heslá', ''), ('snmp_community', ''), ('auth_psk', ''), ('preshared_key', ''),
                            ('Office_Password', ''), ('wifi_pwd', ''), ('cf1', 'Tajné heslo'), ('cf2', 'API key'),
                            ('cf3', 'PIN')):
            self.assertTrue(guests.is_secret_name(name, label), (name, label))

    def test_ordinary_fields_stay_readable(self):
        for name, label in (('name', 'Name'), ('TenantMAC', 'TenantMAC'), ('TypZariadenia', 'TypZariadenia'),
                            ('OfficeHardware', 'OfficeHardware'), ('OfficeHW_SerialNumber', 'Serial number'),
                            ('OfficeHardware_Connection', 'Connection'), ('group', 'Group'), ('comments', 'Comments'),
                            ('cf1', 'Mapping'), ('cf2', 'Keyboard'), ('description', 'Description')):
            self.assertFalse(guests.is_secret_name(name, label), (name, label))

    def test_secrets_inside_structured_values(self):
        value = {'snmp': {'community': 'public1', 'port': 161}, 'users': [{'name': 'a', 'password': 'x'}]}
        self.assertEqual(guests._without_secrets(value), {
            'snmp': {'community': '***', 'port': 161}, 'users': [{'name': 'a', 'password': '***'}]})
