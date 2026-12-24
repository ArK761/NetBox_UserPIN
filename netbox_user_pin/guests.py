"""
PIN-only access: a person without a NetBox account works through a personal link and a PIN of their own.

A technical user without a usable password stands behind the access (the groups of the protected areas give it rights,
exactly as for any user). What is different: no 2FA, no password, no API, never a keeper, an owner or an exception, a
PIN that is chosen by the person alone, waits after wrong PINs (on the personal link a block after the last step), and a short session.
"""
import hashlib
import re
import ipaddress
import logging
import secrets
import time
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.urls import reverse
from django.utils import timezone
from django.utils import translation
from django.utils.translation import gettext as _

from . import areas, crypto, service, work
from .models import AreaGrant, AreaOwner, PinAccess, PinEventAction, PinGuest, UserPin

logger = logging.getLogger('netbox_user_pin.guests')

SESSION_KEY = 'userpin_guest'
MIN_PIN_LENGTH = 8
MAX_PIN_LENGTH = 64
INVITE_DAYS = 7
RESET_MINUTES = 60
DEFAULT_STEP = 5
DEFAULT_WAITS = (10, 20, 30)

__all__ = ('check_pin', 'create', 'delete', 'find', 'guard', 'guest_of', 'invite', 'is_guest', 'pause_seconds',
           'request_reset', 'restore', 'revoke', 'set_pin', 'start_session')


def _hash(token):
    return hashlib.sha256((token or '').encode()).hexdigest()


def _new_token():
    return secrets.token_urlsafe(32)


def guest_of(user):
    """The PinGuest of a user, or None (looked up once per user object)."""
    if not getattr(user, 'is_authenticated', False):
        return None
    cached = getattr(user, '_userpin_guest', False)
    if cached is False:
        cached = PinGuest.objects.filter(user_id=user.pk).first()
        try:
            user._userpin_guest = cached
        except AttributeError:
            pass
    return cached


def is_guest(user):
    return guest_of(user) is not None


def link_path(token):
    return reverse('plugins:netbox_user_pin:guest_login', args=[token])


def find_disabled(token):
    """The access of a link that is disabled or whose validity ended (to say so instead of 'invalid link')."""
    if not token:
        return None
    guest = PinGuest.objects.select_related('user').filter(token_hash=_hash(token)).first()
    if guest is not None and (guest.revoked or (guest.expires and guest.expires <= timezone.now())):
        return guest
    return None


def stop_message(guest):
    """Why the person cannot sign in: disabled (by whom, since when) or the validity ended."""
    if guest.revoked:
        return disabled_message(guest)
    return _('The validity of your account ended on %(time)s. Contact the administrator.') % {
        'time': timezone.localtime(guest.expires).strftime('%d.%m.%Y %H:%M')}


UNBLOCK_EVERY = 3600  # seconds between two requests of one person


def request_unblock(guest, request=None):
    """
    The person asks for the access back (disabled or ended): an e-mail to the administrator who disabled it (or the
    protection keepers). At most once an hour. Returns the usernames told, or [] when nothing was sent now.
    """
    key = f'userpin-unblock-{guest.pk}'
    if cache.get(key):
        return []
    user_model = get_user_model()
    recipients = []
    if guest.revoked:
        who, _when = disabled_by(guest)
        admin = user_model.objects.filter(username=who, is_active=True).first()
        if admin is not None:
            recipients.append(admin)
    if not recipients:
        recipients = areas.keepers()
    link = _absolute(request, reverse('plugins:netbox_user_pin:guests'))
    with translation.override(service.get_settings().language or 'en'):
        if guest.revoked:
            state = _('disabled since %(time)s') % {'time': timezone.localtime(guest.revoked).strftime('%d.%m.%Y %H:%M')}
        elif guest.expires and guest.expires <= timezone.now():
            state = _('its validity ended on %(time)s') % {
                'time': timezone.localtime(guest.expires).strftime('%d.%m.%Y %H:%M')}
        else:
            state = _('blocked after %(n)d wrong PINs') % {'n': guest.failed}
        subject = _('Request to unblock the PIN-only access %(id)s') % {'id': guest.user.username}
        body = _('%(name)s (%(id)s%(alias)s, %(email)s) asks to get the access back – %(state)s.\n\n'
                 'Enable it or extend its validity here: %(link)s') % {
            'name': guest.shown, 'id': guest.user.username, 'alias': f', {guest.alias}' if guest.alias else '',
            'email': guest.email, 'state': state, 'link': link}
        sent = [r.username for r in recipients if service.send_user_mail(r, subject, body, request=request)]
    cache.set(key, True, UNBLOCK_EVERY)
    _log(PinEventAction.GUEST_UNBLOCK_ASKED, guest, guest.user, request, ', '.join(sent) or 'nobody reachable')
    return sent or [r.username for r in recipients]


def set_expiry(guest, actor, expires, request=None):
    """The end of the whole access (None = unlimited); a later end re-arms the e-mails before it."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    if expires is not None and expires <= timezone.now():
        raise ValidationError(_('The end of the access must be in the future.'))
    guest.expires, guest.expiry_warned = expires, ''
    guest.save(update_fields=['expires', 'expiry_warned'])
    _log(PinEventAction.GUEST_EXPIRES, guest, actor, request,
         timezone.localtime(expires).strftime('%Y-%m-%d %H:%M') if expires else 'unlimited')
    _tell(guest, actor, lambda: _('Your access is valid until %(time)s.') % {
        'time': timezone.localtime(expires).strftime('%d.%m.%Y %H:%M')} if expires else
        _('Your access is valid without a time limit.'))
    areas.clear_cache()


def announce_expiry():
    """Hourly: e-mail the person 30 days and 1 day before the end of the access (in their language)."""
    now = timezone.now()
    for guest in PinGuest.objects.select_related('user').filter(revoked__isnull=True, expires__gt=now):
        left = guest.expires - now
        step = '1' if left <= timedelta(days=1) else ('30' if left <= timedelta(days=30) else '')
        if not step or guest.expiry_warned == step or (step == '30' and guest.expiry_warned == '1'):
            continue
        guest.expiry_warned = step
        guest.save(update_fields=['expiry_warned'])
        _say(guest, lambda: (_('Your NetBox access ends on %(time)s') % {
            'time': timezone.localtime(guest.expires).strftime('%d.%m.%Y %H:%M')}, _(
            'Hello %(name)s,\n\nyour access to NetBox ends on %(time)s. If you still need it, ask the administrator '
            'to extend it.') % {'name': guest.shown,
                                'time': timezone.localtime(guest.expires).strftime('%d.%m.%Y %H:%M')}))
        _log(PinEventAction.GUEST_EXPIRY_WARNED, guest, detail=f'{step} day(s) before')


def disabled_by(guest):
    """(username of the administrator, time) of the last disabling, from the audit log."""
    from .models import PinEvent
    event = PinEvent.objects.filter(user=guest.user, action=PinEventAction.GUEST_REVOKED).order_by('-time').first()
    return (event.actor_username or '?', event.time) if event else ('?', guest.revoked)


def disabled_message(guest):
    who, when = disabled_by(guest)
    return _('Your account is temporarily disabled by the administrator %(admin)s (since %(time)s). Contact them.') % {
        'admin': who, 'time': timezone.localtime(when).strftime('%d.%m.%Y %H:%M') if when else ''}


def find(token):
    """The usable access of a link, or None."""
    if not token:
        return None
    guest = PinGuest.objects.select_related('user').filter(token_hash=_hash(token)).first()
    return guest if guest is not None and guest.is_active and guest.user.is_active else None


def _client_ip(request):
    try:
        return ipaddress.ip_address(str(service.get_client_ip(request)))
    except ValueError:
        return None


def _refresh_pin_index(guest, pin):
    """After a key rotation the index moves to the active key at the first right PIN."""
    index = crypto.pin_lookup(pin)
    if guest.pin_index != index:
        guest.pin_index = index
        guest.save(update_fields=['pin_index'])


def _pin_matches(guest, pin):
    """Does ``pin`` fit the PIN of the access (nothing is counted or changed)?"""
    user_pin = UserPin.objects.filter(user=guest.user).first()
    if user_pin is None or not user_pin.is_set:
        return False
    try:
        stored = crypto.decrypt(user_pin.pin_hash, user_pin.aad)
        return bool(service._hasher().verify(stored, pin or ''))
    except Exception:  # noqa: BLE001 - a wrong PIN, a damaged hash: no match
        return False


PIN_EXAMPLE = 'Kava2026Moja'


def pin_rules():
    """(shortest, letter needed, digit needed) of the PINs of the people with a PIN only."""
    settings = service.get_settings()
    return (max(6, min(MAX_PIN_LENGTH, settings.guest_pin_min or MIN_PIN_LENGTH)), settings.guest_pin_letter,
            settings.guest_pin_digit)


def rule_text():
    """The rule of the PIN in words, with an example (for the pages and the e-mails)."""
    shortest, letter, digit = pin_rules()
    parts = [_('at least %(n)d characters') % {'n': shortest}]
    if letter:
        parts.append(_('a letter'))
    if digit:
        parts.append(_('a digit'))
    return _('The PIN has %(rule)s. Example (choose your own): %(example)s') % {
        'rule': ', '.join(parts), 'example': PIN_EXAMPLE}


def _take_pin_index(guest, pin):
    """
    Only a person without a personal number is found by the PIN alone (the old sign-in), so only those PINs are unique.
    """
    if guest.person_number:
        return None
    index = crypto.pin_lookup(pin)
    if PinGuest.objects.exclude(pk=guest.pk).filter(pin_index__in=crypto.pin_lookups(pin)).exists():
        raise ValidationError(_('Choose another PIN.'))
    return index


def _clean_pin(pin):
    pin = pin or ''
    shortest, letter, digit = pin_rules()
    if not shortest <= len(pin) <= MAX_PIN_LENGTH:
        raise ValidationError(_('The PIN must have %(min)d to %(max)d characters.') % {
            'min': shortest, 'max': MAX_PIN_LENGTH})
    if (letter and not any(c.isalpha() for c in pin)) or (digit and not any(c.isdigit() for c in pin)):
        raise ValidationError(rule_text())
    if len(set(pin)) < 4:
        raise ValidationError(_('This PIN is too easy to guess. Use at least four different characters.'))
    return pin


def _parse_ips(text):
    result = []
    for part in (text or '').replace(';', ',').replace('\n', ',').split(','):
        part = part.strip()
        if part:
            try:
                ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise ValidationError(_('"%(value)s" is not an IP address or a network.') % {'value': part})
            result.append(part)
    return ', '.join(result)


def ip_allowed(guest, request):
    if not guest.allowed_ips:
        return True
    try:
        address = ipaddress.ip_address(str(service.get_client_ip(request)))
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(part.strip(), strict=False) for part in guest.allowed_ips.split(','))


def _keeper_level(actor):
    """The protection keepers (CORE / the master while there is none): what concerns all the PIN-only accesses."""
    return areas.is_keeper(actor) or areas._stand_in(actor)


def _may_manage(actor, guest=None):
    """
    The keepers manage every PIN-only access. A section manager only those put under him (``guest.manager``); an
    access made by a keeper belongs to the keepers until one of them moves it under a manager.
    """
    if _keeper_level(actor):
        return True
    if not areas.administers_any(actor):
        return False
    return guest is not None and guest.manager_id == actor.pk


def _log(action, guest, actor=None, request=None, detail=''):
    service.log_event(action, user=guest.user, actor=actor, request=request, scope='guest',
                      detail=f'{guest.email}{" - " + detail if detail else ""}')
    if actor is not None and actor.pk != guest.user_id and not _keeper_level(actor) and action in _WATCHED:
        _tell_keepers(guest, actor, action, detail)


_WATCHED = {PinEventAction.GUEST_CREATED, PinEventAction.GUEST_DELETED, PinEventAction.GUEST_REVOKED,
            PinEventAction.GUEST_INVITED, PinEventAction.GUEST_RULES, PinEventAction.GUEST_EXPIRES,
            PinEventAction.GUEST_UNBLOCKED, PinEventAction.GUEST_WORK, PinEventAction.FORCE_CHANGE}


def _tell_keepers(guest, actor, action, detail):
    """A section manager did something with a PIN-only access: every keeper is told (nothing happens quietly)."""
    settings = service.get_settings()
    with translation.override(settings.language or 'en'):
        label = str(PinEventAction(action).label)
        subject = _('PIN-only access %(id)s: %(what)s') % {'id': guest.user.username, 'what': label}
        body = _('%(actor)s did this with the PIN-only access %(id)s (%(name)s, %(email)s):\n\n%(what)s%(detail)s') % {
            'actor': actor.username, 'id': guest.user.username, 'name': guest.shown, 'email': guest.email,
            'what': label, 'detail': f'\n{detail}' if detail else ''}
    for keeper in areas.keepers():
        service.send_user_mail(keeper, subject, body)


def _mail(guest, subject, body):
    """
    The mail goes to the person's own address, whatever the allowed domains say (the keeper wrote it). Callers that
    want the person's language build the texts inside ``translation.override(language_of(guest))``.
    """
    settings = service.get_settings()
    if not mails_person(guest, settings) or not service.email_configured(settings):
        return False
    try:
        service._deliver(settings, [guest.email], subject, body)
    except Exception as exc:  # noqa: BLE001 - SMTP problems must not break the flow
        logger.warning('Cannot send the PIN-only e-mail to %s: %s', guest.email, exc)
        service.log_event(PinEventAction.MAIL_FAILED, user=guest.user, scope='guest', detail=f'{subject}: {exc}')
        return False
    service.log_event(PinEventAction.MAIL_SENT, user=guest.user, scope='guest', detail=subject)
    return True


def mails_person(guest, settings=None):
    """E-mails to the person: switched on on the PIN-only page and for this access."""
    return (settings or service.get_settings()).guest_mail_person and guest.mail_person


def mails_changes(guest, settings=None):
    """Summary of what the person changed to the administrators: on the PIN-only page and for this access."""
    return (settings or service.get_settings()).guest_mail_changes and guest.mail_changes


def _tell(guest, actor, what):
    """One e-mail to the person about an action of an administrator; ``what`` is built in the person's language."""
    _say(guest, lambda: (_('Your NetBox access was changed'), _(
        'Hello %(name)s,\n\nthe administrator %(admin)s changed your access to NetBox:\n\n%(what)s') % {
            'name': guest.shown, 'admin': actor.get_full_name() or actor.username, 'what': what()}))


def _say(guest, make):
    """E-mail the person in their own language: ``make`` returns (subject, body) built under that language."""
    with translation.override(language_of(guest)):
        subject, body = make()
    return _mail(guest, subject, body)


def _absolute(request, path):
    return service.absolute_url(path, request)


def _may_put_in(actor, group):
    """The keepers (anywhere) and the manager of the section that holds the group."""
    return areas.is_keeper(actor) or areas.owns(actor, group.area, group.target)


def _join(group, user, actor, request):
    if areas._may_grant(actor, group.area, group.target):
        return areas.add_member(group, user, None, actor, request=request, notify=False)
    grant = AreaGrant.objects.create(area=group.area, user=user, profile=group, expires=None, granted_by=actor,
                                     granted_by_name=actor.username, target=group.target)
    areas._log(PinEventAction.AREA_GRANTED, group.area, actor, user=user, request=request,
               detail=f'{group.target} ({", ".join(group.rights)}) by a protection keeper')
    areas.clear_cache()
    return grant


LANGUAGES = (('', 'default'), ('sk', 'Slovenčina'), ('en', 'English'))


def next_account_id():
    """The stable username of a new PIN-only account: PinUser0001, PinUser0002 ... (never reused, never renamed)."""
    import re
    numbers = [int(m.group(1)) for m in (re.fullmatch(r'PinUser(\d+)', u) for u in
                                         get_user_model().objects.filter(username__startswith='PinUser')
                                         .values_list('username', flat=True)) if m]
    return f'PinUser{max(numbers, default=0) + 1:04d}'


def language_of(guest):
    """Language of the PIN pages and e-mails for this person."""
    return (guest.pin_language if guest is not None and guest.pin_language else None) \
        or service.get_settings().language or 'en'


def _set_ui_language(guest):
    """The NetBox interface language of the account (its own preference, like any user)."""
    try:
        config = guest.user.config
        if guest.ui_language:
            config.set('locale.language', guest.ui_language, commit=True)
        else:
            config.clear('locale.language', commit=True)
    except Exception as exc:  # noqa: BLE001 - a missing preference must not break the change
        logger.warning('Cannot set the language of %s: %s', guest.user, exc)


def set_languages(guest, actor, pin_language=None, ui_language=None, request=None):
    """Languages of one person: PIN pages / e-mails, and the NetBox interface. ``actor=None`` = the person."""
    if actor is not None and not _may_manage(actor, guest):
        raise PermissionDenied
    valid = {code for code, _label in LANGUAGES}
    fields = []
    if pin_language is not None and pin_language in valid and pin_language != guest.pin_language:
        guest.pin_language = pin_language
        fields.append('pin_language')
    if ui_language is not None and ui_language in valid and ui_language != guest.ui_language:
        guest.ui_language = ui_language
        fields.append('ui_language')
    if fields:
        guest.save(update_fields=fields)
        if 'ui_language' in fields:
            _set_ui_language(guest)
        _log(PinEventAction.GUEST_RULES, guest, actor or guest.user, request,
             f'languages: PIN {guest.pin_language or "default"}, NetBox {guest.ui_language or "default"}')
        if actor is not None:
            names = dict(LANGUAGES)
            _tell(guest, actor, lambda: _('Language of the PIN pages and e-mails: %(pin)s; of NetBox: %(ui)s.') % {
                'pin': names.get(guest.pin_language, '-'), 'ui': names.get(guest.ui_language, '-')})


def set_alias(guest, actor, alias, description='', request=None):
    """Alias and description are texts only: the account keeps its ID (username), nothing in NetBox is renamed."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    alias, description = (alias or '').strip()[:100], (description or '').strip()[:150]
    if (alias, description) == (guest.alias, guest.description):
        return guest.alias
    guest.alias, guest.description = alias, description
    guest.save(update_fields=['alias', 'description'])
    _log(PinEventAction.GUEST_RULES, guest, actor, request, f'alias: {guest.alias}; description: {guest.description}')
    _tell(guest, actor, lambda: _('Name shown with your account: %(alias)s; description: %(description)s.') % {
        'alias': guest.alias or '-', 'description': guest.description or '-'})
    return guest.alias


def set_person_number(guest, actor, number, request=None):
    """The personal number of the organisation: the administrator sets it, the person signs in with it and the PIN."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    number = (number or '').strip()[:40]
    if guest.person_number:
        if number and number != guest.person_number:
            raise ValidationError(_('The personal number cannot be changed.'))
        return guest.person_number
    if not number:
        return None
    else:
        if PinGuest.objects.exclude(pk=guest.pk).filter(person_number__iexact=number).exists():
            raise ValidationError(_('This personal number belongs to another access.'))
        guest.person_number = number
        guest.pin_index = None  # found by the number from now on: its PIN need not be unique
    guest.save(update_fields=['person_number', 'pin_index'])
    _log(PinEventAction.GUEST_RULES, guest, actor, request, f'personal number: {guest.person_number or "-"}')
    if guest.person_number:
        _tell(guest, actor, lambda: _(
            'Your personal number is %(number)s. From now on you sign in to the PIN page with two fields: the '
            'personal number and your PIN.') % {'number': guest.person_number})
    return guest.person_number


def set_pin_policy(actor, number_required, minimum, letter, digit, request=None):
    """
    The rules of the PIN-only sign-in for everybody: the personal number a must, the shortest PIN, a letter / a digit.
    Whoever is made to change: an e-mail now and a new PIN at the next sign-in (with an example).
    """
    if not _keeper_level(actor):
        raise PermissionDenied
    settings = service.get_settings()
    try:
        minimum = int(minimum)
    except (TypeError, ValueError):
        minimum = settings.guest_pin_min
    if not 6 <= minimum <= MAX_PIN_LENGTH:
        raise ValidationError(_('The shortest PIN is 6 to %(max)d characters.') % {'max': MAX_PIN_LENGTH})
    number_required, letter, digit = bool(number_required), bool(letter), bool(digit)
    people = PinGuest.objects.select_related('user').filter(revoked__isnull=True)
    newly_number = number_required and not settings.guest_number_required
    if newly_number:
        missing = [g.user.username for g in people.filter(person_number__isnull=True)]
        if missing:
            raise ValidationError(_('Set the personal number first: %(people)s.') % {
                'people': ', '.join(missing[:10]) + (' ...' if len(missing) > 10 else '')})
    stricter = (minimum > settings.guest_pin_min or (letter and not settings.guest_pin_letter)
                or (digit and not settings.guest_pin_digit))
    settings.guest_number_required = number_required
    settings.guest_pin_min, settings.guest_pin_letter, settings.guest_pin_digit = minimum, letter, digit
    settings.save()
    service.log_event(PinEventAction.GUEST_RULES, actor=actor, request=request, scope='guest',
                      detail=f'sign-in: personal number {"required" if number_required else "not required"}; PIN: '
                             f'{minimum}+ characters, letter {letter}, digit {digit}')
    if not (newly_number or stricter):
        return 0
    from .models import UserPin
    for guest in people:
        if stricter and has_pin(guest):
            UserPin.objects.filter(user=guest.user).exclude(pin_hash='').update(must_change=True)

        def make(guest=guest):
            lines = [_('Hello %(name)s,') % {'name': guest.shown}, '']
            if newly_number:
                lines.append(_('From now on you MUST sign in to the PIN page with your personal number (%(number)s) '
                               'and your PIN. The PIN alone no longer works.') % {'number': guest.person_number})
            if stricter:
                lines.append(_('The rules of the PIN changed. At your next sign-in with the old data you will be '
                               'asked to choose a new PIN. %(rule)s') % {'rule': rule_text()})
            return _('Your NetBox sign-in is changing'), '\n'.join(lines)
        _say(guest, make)
    return people.count()


MAIL_EVERY = (5, 15, 30, 60, 120, 240, 1440)


def set_mail_mode(actor, mode, every, request=None):
    """How the administrators get the changes: a summary every ``every`` minutes, or at every change (never both)."""
    if not _keeper_level(actor):
        raise PermissionDenied
    mode = 'each' if mode == 'each' else 'summary'
    try:
        every = int(every)
    except (TypeError, ValueError):
        every = 60
    if every not in MAIL_EVERY:
        raise ValidationError(_('Choose one of the offered intervals.'))
    settings = service.get_settings()
    settings.guest_mail_mode, settings.guest_mail_every = mode, every
    settings.save()
    service.log_event(PinEventAction.GUEST_RULES, actor=actor, request=request, scope='guest',
                      detail=f'changes to the administrators: {mode}' + (f' every {every} min' if mode == 'summary' else ''))


def set_mails(guest, actor, person, changes, request=None):
    """E-mails of one access (``guest``) or on the PIN-only page (``guest=None``): to the person / to the administrators."""
    if not (_may_manage(actor, guest) if guest is not None else _keeper_level(actor)):
        raise PermissionDenied
    person, changes = bool(person), bool(changes)
    if guest is None:
        settings = service.get_settings()
        settings.guest_mail_person, settings.guest_mail_changes = person, changes
        settings.save()
        service.log_event(PinEventAction.GUEST_RULES, actor=actor, request=request, scope='guest',
                          detail=f'e-mails: to the people {person}, to the administrators {changes}')
        return
    guest.mail_person, guest.mail_changes = person, changes
    guest.save(update_fields=['mail_person', 'mail_changes'])
    _log(PinEventAction.GUEST_RULES, guest, actor, request,
         f'e-mails: to the person {person}, to the administrators {changes}')


def _clean_work(country, days, start, end):
    """Validate a set of working-time rules; returns (country, days, start, end)."""
    country = (country or '').strip().upper()
    if country and country not in dict(work.country_choices()):
        raise ValidationError(_('Choose a country from the list.'))
    days = work.clean_days(days or '')
    if not days:
        raise ValidationError(_('Choose at least one working day.'))
    start, end = work.parse_time(start), work.parse_time(end)
    if start is None or end is None or start >= end:
        raise ValidationError(_('The working time must end after it starts (e.g. 06:00 to 16:00).'))
    return country, days, start, end


def set_work_general(actor, on, country, days, start, end, request=None):
    """The general working time of the PIN-only accesses (keepers): the country of the holidays, the days, the hours."""
    if not _keeper_level(actor):
        raise PermissionDenied
    country, days, start, end = _clean_work(country or 'SK', days, start, end)
    settings = service.get_settings()
    settings.guest_work_on, settings.guest_work_country, settings.guest_work_days = bool(on), country, days
    settings.guest_work_from, settings.guest_work_to = start, end
    settings.save()
    service.log_event(PinEventAction.GUEST_WORK, actor=actor, request=request, scope='guest',
                      detail=f'general: {"on" if on else "off"}, {country}, days {days}, {start:%H:%M}-{end:%H:%M}')


def set_work(guest, actor, mode, country='', days='', start=None, end=None, request=None):
    """The working time of one access: 'general' (the rules of the page), 'own' (given here) or 'none' (no limit)."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    mode = mode if mode in ('general', 'own', 'none') else 'general'
    if mode == 'general':
        # hours changed while "the general rules" is chosen would be thrown away without a word: say it instead
        general = service.get_settings()
        shown = (guest.work_country or general.guest_work_country, work.clean_days(guest.work_days or general.guest_work_days),
                 guest.work_from or general.guest_work_from, guest.work_to or general.guest_work_to)
        try:
            sent = _clean_work(country, days, start, end)
            sent = (sent[0], sent[1], sent[2], sent[3])
        except ValidationError:
            sent = shown  # nothing usable was sent: nothing was changed
        if (sent[0], sent[1], sent[2].replace(second=0, microsecond=0), sent[3].replace(second=0, microsecond=0)) != (
                shown[0], shown[1], shown[2].replace(second=0, microsecond=0), shown[3].replace(second=0, microsecond=0)):
            raise ValidationError(_(
                'The general working time applies to this access, so the changed days or hours cannot be saved. '
                'Choose "own rules" to give this access its own working time, or "no limit".'))
        # back to the general rules: the access takes the time of the general rules (no leftovers of its own)
        guest.work_country, guest.work_days, guest.work_from, guest.work_to = '', '', None, None
    if mode == 'own':
        country, days, start, end = _clean_work(country, days, start, end)
        guest.work_country, guest.work_days, guest.work_from, guest.work_to = country, days, start, end
    guest.work_mode = mode
    guest.save(update_fields=['work_mode', 'work_country', 'work_days', 'work_from', 'work_to'])
    _log(PinEventAction.GUEST_WORK, guest, actor, None, f'{mode}' + (
        f': {country}, days {days}, {start:%H:%M}-{end:%H:%M}' if mode == 'own' else ''))
    _tell(guest, actor, lambda: (_('Your working time: %(rules)s.') % {'rules': work.describe(rules)})
          if (rules := work.rules_of(guest)) else _('Your access has no working-time limit.'))


def work_status(guest, settings=None):
    """(kind, text) of the working time of one access: 'own' / 'none' / 'general' (written next to the person)."""
    settings = settings or service.get_settings()
    rules = work.rules_of(guest, settings)
    if guest.work_mode == 'own':
        return 'own', _('Working time: set individually') + (f' ({work.describe(rules)})' if rules else '')
    if guest.work_mode == 'none':
        return 'none', _('Working time: off (no limit)')
    if rules is None:
        return 'general', _('Working time: the general time applies, but it is switched off (no limit)')
    return 'general', _('Working time: the general time applies') + f' ({work.describe(rules)})'


def set_manager(guest, actor, manager):
    """A keeper moves the access under a section manager (or back to the keepers: ``manager`` None)."""
    if not _keeper_level(actor):
        raise PermissionDenied
    if manager is not None and not AreaOwner.objects.filter(user=manager).exists():
        raise ValidationError(_('%(user)s manages no section.') % {'user': manager.username})
    before = guest.manager
    guest.manager = manager
    guest.save(update_fields=['manager'])
    _log(PinEventAction.GUEST_MANAGER, guest, actor, detail=f'manager: {before.username if before else "keepers"}'
         f' -> {manager.username if manager else "keepers"}')
    for person in {before, manager} - {None}:
        service.send_user_mail(person, _('PIN-only access %(id)s: manager changed') % {'id': guest.user.username}, _(
            'The PIN-only access %(id)s (%(name)s) is now managed by %(who)s.') % {
                'id': guest.user.username, 'name': guest.shown, 'who': manager.username if manager else _('the keepers')})


def display(guest):
    """'PinUser0001 – alias (name)' for lists."""
    parts = [guest.label]
    if guest.alias:
        parts.append(guest.alias)
    return ' – '.join(parts)


def create(name, email, group, actor, expires=None, ips='', idle=30, hours=8, note='', request=None, alias='',
           description='', pin_language='', ui_language='', person_number=''):
    """
    Create the access: the technical user, its group and the personal link. Returns ``(guest, token)``; the token is
    shown only now (and e-mailed by ``invite``).
    """
    if not (_keeper_level(actor) or areas.administers_any(actor)):
        raise PermissionDenied
    if group is not None and not _may_put_in(actor, group):
        raise PermissionDenied  # a section manager puts people only into the groups of his section
    if group is None and not _keeper_level(actor):
        raise ValidationError(_('Choose a group of your section.'))
    name = (name or '').strip()[:150]
    email = (email or '').strip().lower()
    if not name:
        raise ValidationError(_('Write the name of the person.'))
    try:
        validate_email(email)
    except ValidationError:
        raise ValidationError(_('Write a valid e-mail address.'))
    if PinGuest.objects.filter(email__iexact=email).exists():
        raise ValidationError(_('An access with this e-mail address exists.'))
    owner = get_user_model().objects.filter(email__iexact=email).first()
    if owner is not None:
        raise ValidationError(_(
            'The PIN-only access cannot be created. The address %(email)s already belongs to the NetBox account '
            '%(user)s. This person signs in to NetBox with their own account, so a PIN-only access is not needed: add '
            'the account to the group as a regular user. If they really need a PIN-only access, first delete the '
            'account %(user)s or change its e-mail to another address (Admin > Users > %(user)s: %(url)s), then '
            'create the access again.') % {'email': email, 'user': owner.username,
                                            'url': reverse('users:user', kwargs={'pk': owner.pk})})
    if group is not None and (group.private or not group.target):
        raise ValidationError(_('Choose a group.'))
    if expires is not None and expires <= timezone.now():
        raise ValidationError(_('The end of the access must be in the future.'))
    idle, hours = int(idle or 30), int(hours or 8)
    if not 5 <= idle <= 240 or not 1 <= hours <= 24:
        raise ValidationError(_('Idle time is 5 to 240 minutes, the whole session 1 to 24 hours.'))
    ips = _parse_ips(ips)
    alias = (alias or '').strip()[:100]
    person_number = (person_number or '').strip()[:40] or None
    if person_number is None and service.get_settings().guest_number_required:
        raise ValidationError(_('Write the personal number of the person.'))
    if person_number and PinGuest.objects.filter(person_number__iexact=person_number).exists():
        raise ValidationError(_('This personal number belongs to another access.'))
    description = ' – '.join(x for x in ((description or '').strip(), (note or '').strip()) if x)[:150]
    valid = {code for code, _label in LANGUAGES}
    pin_language = pin_language if pin_language in valid else ''
    ui_language = ui_language if ui_language in valid else ''
    token = _new_token()
    with transaction.atomic():
        user_model = get_user_model()
        user = user_model(username=next_account_id(), first_name=name[:150], email=email,
                          is_active=True, is_superuser=False)
        user.set_unusable_password()
        user.save()
        UserPin.objects.create(user=user, access=PinAccess.ALLOWED)
        guest = PinGuest.objects.create(
            user=user, name=name, email=email, token_hash=_hash(token), expires=expires, allowed_ips=ips,
            idle_minutes=idle, max_hours=hours, created_by_name=actor.username,
            manager=None if _keeper_level(actor) else actor,
            description=description, alias=alias, person_number=person_number, pin_language=pin_language, ui_language=ui_language,
            invite_expires=timezone.now() + timedelta(days=INVITE_DAYS))
        if group is not None:
            _join(group, user, actor, request)
    _log(PinEventAction.GUEST_CREATED, guest, actor, request,
         f'{group.area.name} / {group.name}' if group is not None else 'no group yet')
    if ui_language:
        _set_ui_language(guest)
    return guest, token


def invite(guest, actor, request=None):
    """
    Send the personal link (a new one: the old link stops working). A person who has no PIN yet has 7 days to set it.
    Returns ``(token, sent)``.
    """
    if not _may_manage(actor, guest):
        raise PermissionDenied
    token = _new_token()
    now = timezone.now()
    guest.token_hash = _hash(token)
    if not UserPin.objects.filter(user=guest.user).exclude(pin_hash='').exists():
        guest.invite_expires = now + timedelta(days=INVITE_DAYS)
    guest.save(update_fields=['token_hash', 'invite_expires'])
    link = _absolute(request, link_path(token))
    sent = _say(guest, lambda: (_('Your access to NetBox'), _(
        'Hello %(name)s,\n\nyou were given access to NetBox through a PIN.\n\nYour personal link:\n%(link)s\n\n'
        '%(first)s\nKeep the link to yourself: it works only together with your PIN.') % {
            'name': guest.shown, 'link': link,
            'first': (_('Open it and choose your own PIN within %(days)d days.') % {'days': INVITE_DAYS}
                      if guest.invite_expires and not has_pin(guest) else _('Open it and enter your PIN.'))
            + '\n' + _('Afterwards save this page and sign in there with your PIN only: %(page)s') % {
                'page': _absolute(request, login_path())}}))
    _log(PinEventAction.GUEST_INVITED, guest, actor, request, 'sent' if sent else 'not sent')
    return token, sent


def parse_waits(text):
    """'10,20,30' -> (10, 20, 30); 1 to 10 waits of 1 to 3600 seconds."""
    try:
        waits = tuple(int(part) for part in str(text or '').replace(';', ',').split(',') if part.strip())
    except ValueError:
        raise ValidationError(_('Write the waits as whole seconds separated by commas, e.g. 10,20,30.'))
    if not 1 <= len(waits) <= 10 or not all(1 <= w <= 3600 for w in waits):
        raise ValidationError(_('1 to 10 waits, each 1 to 3600 seconds.'))
    return waits


def rules(guest=None):
    """(wrong PINs per step, waits) – the person's own rules or the defaults."""
    settings = service.get_settings()
    step = (guest.step_attempts if guest is not None and guest.step_attempts else None) \
        or settings.guest_step_attempts or DEFAULT_STEP
    try:
        waits = parse_waits(guest.waits if guest is not None and guest.waits else settings.guest_waits)
    except ValidationError:
        waits = DEFAULT_WAITS
    return step, waits


def rules_text(guest=None):
    step, waits = rules(guest)
    return _('%(n)d wrong PINs, wait %(waits)s s; then blocked') % {'n': step, 'waits': ' / '.join(map(str, waits))}


def set_rules(guest, actor, step, waits, request=None):
    """Own rules of one person (``guest``) or the defaults (``guest=None``); empty values = back to the defaults."""
    if not (_may_manage(actor, guest) if guest is not None else _keeper_level(actor)):
        raise PermissionDenied
    step = int(step) if str(step or '').strip() else None
    if step is not None and not 1 <= step <= 50:
        raise ValidationError(_('Wrong PINs per step: 1 to 50.'))
    waits = ','.join(map(str, parse_waits(waits))) if str(waits or '').strip() else ''
    if guest is None:
        settings = service.get_settings()
        settings.guest_step_attempts = step or DEFAULT_STEP
        settings.guest_waits = waits or ','.join(map(str, DEFAULT_WAITS))
        settings.save()
        service.log_event(PinEventAction.GUEST_RULES, actor=actor, request=request, scope='guest',
                          detail=f'defaults: {settings.guest_step_attempts} / {settings.guest_waits}')
        return
    guest.step_attempts, guest.waits = step, waits
    guest.save(update_fields=['step_attempts', 'waits'])
    _log(PinEventAction.GUEST_RULES, guest, actor, request, f'{step or "default"} / {waits or "default"}')
    _tell(guest, actor, lambda: _('Rules for wrong PINs: %(rules)s.') % {'rules': rules_text(guest)})


def unblock(guest, actor, request=None):
    """The old PIN works again; the counting starts from zero."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    guest.failed, guest.retry_after, guest.blocked = 0, None, None
    guest.save(update_fields=['failed', 'retry_after', 'blocked'])
    _log(PinEventAction.GUEST_UNBLOCKED, guest, actor, request)
    _say(guest, lambda: (_('Your NetBox access works again'), _(
        'Hello %(name)s,\n\nthe administrator unblocked your access. You can sign in with your PIN again.') % {
            'name': guest.shown}))


def force_change(guest, actor, request=None):
    """Like 'User must change password at next logon': the next sign-in asks for a new PIN."""
    if not _may_manage(actor, guest):
        raise PermissionDenied
    UserPin.objects.filter(user=guest.user).exclude(pin_hash='').update(must_change=True)
    service.log_event(PinEventAction.FORCE_CHANGE, user=guest.user, actor=actor, request=request, scope='guest')
    with translation.override(language_of(guest)):
        _say(guest, lambda: (_('You must change your PIN'), _(
            'Hello %(name)s,\n\nthe administrator %(admin)s asked you to choose a new PIN. If you are signed in, you '
            'are asked for it right away; otherwise at your next sign-in.') % {
                'name': guest.shown, 'admin': actor.username}))


def must_change(guest):
    """The PIN expired (rotation) or a change was forced."""
    return service.pin_expired(guest.user)


def pin_valid_until(guest):
    return service.pin_expires_at(UserPin.objects.filter(user=guest.user).first())


def _block(guest, request):
    guest.blocked = timezone.now()
    guest.save(update_fields=['blocked'])
    _log(PinEventAction.GUEST_BLOCKED, guest, request=request, detail=f'after {guest.failed} wrong PINs')
    _say(guest, lambda: (_('Your NetBox access is blocked'), _(
        'Hello %(name)s,\n\nafter %(n)d wrong PINs your access was blocked. Ask the administrator to unblock it or to '
        'send you a link for a new PIN.') % {'name': guest.shown, 'n': guest.failed}))
    for keeper in areas.keepers():
        service.send_user_mail(keeper, _('PIN-only access blocked: %(name)s') % {'name': guest.shown}, _(
            'The PIN-only access of %(name)s (%(email)s) was blocked after %(n)d wrong PINs. Unblock it or send a '
            'reset e-mail on the page People with a PIN only.') % {
                'name': guest.shown, 'email': guest.email, 'n': guest.failed}, request=request)


def _after_wrong(guest, request):
    """Count a wrong PIN: a wait after every step, a block after the last one. Returns 'wrong' or 'locked'."""
    step, waits = rules(guest)
    guest.failed += 1
    if guest.failed > step * len(waits):
        guest.save(update_fields=['failed'])
        _log(PinEventAction.GUEST_FAILED, guest, request=request, detail=f'attempt {guest.failed}')
        _block(guest, request)
        return 'locked'
    if guest.failed % step == 0:
        guest.retry_after = timezone.now() + timedelta(seconds=waits[guest.failed // step - 1])
    guest.save(update_fields=['failed', 'retry_after'])
    _log(PinEventAction.GUEST_FAILED, guest, request=request, detail=f'attempt {guest.failed}')
    return 'wrong'


def has_pin(guest):
    return UserPin.objects.filter(user=guest.user).exclude(pin_hash='').exists()


def pause_seconds(guest):
    """Seconds the person must still wait before the next attempt."""
    if guest.retry_after is None:
        return 0
    return max(0, int((guest.retry_after - timezone.now()).total_seconds()) + 1)


def set_pin(guest, pin, request=None, first=False):
    """The person chooses a PIN (the first one, after a reset, or - ``first=False`` - a change)."""
    pin = _clean_pin(pin)
    if not first and _pin_matches(guest, pin):
        raise ValidationError(_('The new PIN must differ from the current one.'))
    index = _take_pin_index(guest, pin)
    with transaction.atomic():
        user_pin = UserPin.objects.select_for_update().get(user=guest.user)
        user_pin.pin_hash = service._hash_and_encrypt(user_pin, pin)
        user_pin.version += 1
        user_pin.changed = timezone.now()
        user_pin.must_change = False
        user_pin.failed_attempts = 0
        user_pin.locked_until = None
        user_pin.save()
        guest.failed, guest.retry_after, guest.reset_hash, guest.reset_expires = 0, None, '', None
        guest.invite_expires, guest.pin_index, guest.blocked = None, index, None
        guest.save(update_fields=['failed', 'retry_after', 'reset_hash', 'reset_expires', 'invite_expires',
                                  'pin_index', 'blocked'])
    _log(PinEventAction.GUEST_PIN, guest, guest.user, request, 'first' if first else 'changed')


def check_pin(guest, pin, request=None):
    """
    ``'ok'``, ``'wrong'``, ``'pause'`` (do not even try), ``'nopin'``, ``'locked'`` (too many wrong PINs, only an
    administrator unblocks) or ``'blocked'`` (revoked / ended / other address). See ``rules()``.
    """
    if guest.revoked:
        return 'disabled'
    if guest.expires and guest.expires <= timezone.now():
        return 'ended'
    if not guest.is_active or not guest.user.is_active or not ip_allowed(guest, request):
        return 'blocked'
    if guest.blocked:
        return 'locked'
    if pause_seconds(guest):
        return 'pause'
    with transaction.atomic():
        user_pin = UserPin.objects.select_for_update().get(user=guest.user)
        # once more under the lock: attempts sent at the same time wait here one after another, and those before this one
        # may have blocked the access or started a wait
        guest = PinGuest.objects.select_for_update().get(pk=guest.pk)
        if guest.blocked:
            return 'locked'
        if pause_seconds(guest):
            return 'pause'
        if not user_pin.is_set:
            return 'nopin'
        try:
            stored = crypto.decrypt(user_pin.pin_hash, user_pin.aad)
        except crypto.DecryptionError:
            return 'blocked'
        if service._check_hash(user_pin, stored, pin):
            guest.failed, guest.retry_after = 0, None
            if guest.person_number:
                pass
            elif guest.pin_index:
                _refresh_pin_index(guest, pin)
            elif not PinGuest.objects.exclude(pk=guest.pk).filter(pin_index__in=crypto.pin_lookups(pin)).exists():
                guest.pin_index = crypto.pin_lookup(pin)
                guest.save(update_fields=['pin_index'])
            guest.last_login = timezone.now()
            try:
                guest.last_ip = (str(service.get_client_ip(request)) or None) if request is not None else None
            except ValueError:
                guest.last_ip = None
            guest.save(update_fields=['failed', 'retry_after', 'last_login', 'last_ip'])
            return 'ok'
        return _after_wrong(guest, request)


def request_reset(guest, request=None, actor=None):
    """
    An e-mail with a link for a new PIN (valid 1 hour, once): the person forgot it (at most one per minute), or an
    administrator (``actor``) sends it, e.g. to a blocked access – the new PIN also unblocks it.
    """
    now = timezone.now()
    if actor is not None and not _may_manage(actor, guest):
        raise PermissionDenied
    if guest.revoked or not guest.is_active or (actor is None and guest.reset_sent and guest.reset_sent > now - timedelta(seconds=60)):
        return False
    token = _new_token()
    guest.reset_hash, guest.reset_expires, guest.reset_sent = _hash(token), now + timedelta(minutes=RESET_MINUTES), now
    guest.save(update_fields=['reset_hash', 'reset_expires', 'reset_sent'])
    link = _absolute(request, reverse('plugins:netbox_user_pin:guest_reset', args=[token]))
    sent = _say(guest, lambda: (_('New PIN for your NetBox access'), _(
        'Hello %(name)s,\n\nyou asked for a new PIN. Open this link and choose it (valid %(minutes)d minutes, once):'
        '\n%(link)s\n\nIf it was not you, ignore this message.') % {
            'name': guest.shown, 'link': link, 'minutes': RESET_MINUTES}))
    _log(PinEventAction.GUEST_RESET, guest, actor, request=request,
         detail=('sent by the administrator' if actor else 'requested') + ('' if sent else ' (not sent)'))
    return sent


def find_reset(token):
    if not token:
        return None
    guest = PinGuest.objects.select_related('user').filter(reset_hash=_hash(token)).first()
    if guest is None or not guest.is_active or not guest.reset_expires or guest.reset_expires < timezone.now():
        return None
    return guest


def revoke(guest, actor, request=None):
    if not _may_manage(actor, guest):
        raise PermissionDenied
    guest.revoked = timezone.now()
    guest.save(update_fields=['revoked'])
    guest.user.is_active = False  # every session of the account ends at the next request
    guest.user.save(update_fields=['is_active'])
    _log(PinEventAction.GUEST_REVOKED, guest, actor, request)
    _say(guest, lambda: (_('Your NetBox access was disabled'), _(
        'Hello %(name)s,\n\nthe administrator %(admin)s disabled your access to NetBox on %(time)s. Signing in with '
        'your PIN shows a page where you can ask the administrator to enable it again.') % {
            'name': guest.shown, 'admin': actor.get_full_name() or actor.username,
            'time': timezone.localtime(guest.revoked).strftime('%d.%m.%Y %H:%M')}))
    areas.clear_cache()


def restore(guest, actor, request=None):
    if not _may_manage(actor, guest):
        raise PermissionDenied
    guest.revoked = None
    guest.save(update_fields=['revoked'])
    guest.user.is_active = True
    guest.user.save(update_fields=['is_active'])
    _say(guest, lambda: (_('Your NetBox access works again'), _(
        'Hello %(name)s,\n\nthe administrator enabled your access again. You can sign in with your PIN.') % {
            'name': guest.shown}))
    _log(PinEventAction.GUEST_INVITED, guest, actor, request, 'restored')
    areas.clear_cache()


def delete(guest, actor, request=None):
    if not _may_manage(actor, guest):
        raise PermissionDenied
    _log(PinEventAction.GUEST_DELETED, guest, actor, request)
    _say(guest, lambda: (_('Your NetBox access was deleted'), _(
        'Hello %(name)s,\n\nthe administrator %(admin)s deleted your access to NetBox. Your PIN does not work any '
        'more.') % {'name': guest.shown, 'admin': actor.get_full_name() or actor.username}))
    guest.user.delete()  # takes the access, the PIN and the grants along; the changelog keeps the name
    areas.clear_cache()


def groups_of(guest):
    now = timezone.now()
    return [g for g in AreaGrant.objects.filter(user=guest.user, revoked__isnull=True).select_related('profile', 'area')
            if g.expires is None or g.expires > now]


#
# The session
#

def _backend():
    """NetBox's own permission backend (the one that is configured; ModelBackend may not be)."""
    from django.conf import settings as django_settings
    wanted = 'netbox.authentication.ObjectPermissionBackend'
    backends = list(django_settings.AUTHENTICATION_BACKENDS)
    return wanted if wanted in backends else backends[-1]


def start_session(request, guest, link=''):
    from django.contrib.auth import login
    login(request, guest.user, backend=_backend())  # also renews the session key
    version = UserPin.objects.get(user=guest.user).version
    now = time.time()
    request.session[SESSION_KEY] = {'id': guest.pk, 'start': now, 'last': now, 'ver': version,
                                    'link': link}  # (login() flushes the session of a browser that held another user)
    _log(PinEventAction.GUEST_LOGIN, guest, guest.user, request)


def end_session(request):
    from django.contrib.auth import logout
    link = (request.session.get(SESSION_KEY) or {}).get('link', '')
    logout(request)
    return link


def session_problem(request, guest):
    """Why the session of this access must end ('' = none). Touches the idle clock."""
    data = request.session.get(SESSION_KEY)
    if not data or data.get('id') != guest.pk:
        return 'login'
    if not guest.is_active or not guest.user.is_active:
        return 'revoked'
    if not ip_allowed(guest, request):
        return 'ip'
    user_pin = UserPin.objects.filter(user=guest.user).first()
    if user_pin is None or user_pin.version != data.get('ver'):
        return 'pin'
    now = time.time()
    if now - data.get('last', 0) > guest.idle_minutes * 60:
        return 'idle'
    if now - data.get('start', 0) > guest.max_hours * 3600:
        return 'max'
    if not request.path_info.startswith(('/htmx/', '/static/', '/api/')) and request.headers.get('HX-Request') != 'true':
        data['last'] = now
        request.session[SESSION_KEY] = data
    return ''


def seconds_left(request, guest):
    data = request.session.get(SESSION_KEY) or {}
    now = time.time()
    return max(0, int(min(data.get('last', now) + guest.idle_minutes * 60, data.get('start', now) + guest.max_hours * 3600)
                      - now))


OPEN_PATHS = ('/plugins/user-pin/guest/', '/static/', '/media/', '/htmx/')
# what a PIN-only person never reaches, whatever the groups say: the account pages, the tokens, the admin of NetBox
CLOSED_PATHS = ('/user/', '/admin/', '/api/users/', '/core/', '/api/core/', '/graphql/', '/login/', '/oauth/',
                '/social-auth/', '/plugins/user-pin/')


OWN_CONFIG = '/api/users/config/'


def _drop_down_request(request):
    """The request a drop-down of a form field sends: the brief list of a type, or the values of a select custom field."""
    if request.method != 'GET':
        return False
    path = request.path_info
    if path.startswith('/api/extras/custom-field-choice-sets/') and path.rstrip('/').endswith('/choices'):
        return True
    return bool(request.GET.get('brief')) and not path.startswith(('/api/schema', '/api/docs', '/api/status',
                                                                   '/api/authentication-check'))


GRACE_KEY = 'userpin_grace_used'
_EDIT_PAGE = re.compile(r'/(add|edit|delete|import|bulk-edit|bulk-delete|bulk-rename|bulk-import)/?$')
_FREE_PATHS = ('/plugins/user-pin/', '/api/users/config', '/static/', '/media/', '/htmx/', '/logout/')


def _working_time_gate(request, guest):
    """
    Outside the working time the person only reads: no save, no add / edit / delete page. The last minutes after the end
    allow one save (``request._userpin_grace_save``; the middleware notes it when it went through).
    """
    path = request.path_info
    if path.startswith(_FREE_PATHS):
        return None
    writes = request.method not in work.SAFE_METHODS
    if not (writes or _EDIT_PAGE.search(path)):
        return None
    mode = work.write_state(guest)
    if mode == 'free':
        return None
    today = timezone.localdate().isoformat()
    if mode == 'once' and request.session.get(GRACE_KEY) != today:
        if writes:
            request._userpin_grace_save = True  # the one save of the last minutes
        return None
    from django.contrib import messages
    from django.http import HttpResponse, JsonResponse
    from django.shortcuts import redirect
    text = work.read_only_text(guest)
    if path.startswith('/api/') or 'application/json' in request.headers.get('Accept', ''):
        return JsonResponse({'detail': text}, status=403)
    if request.headers.get('HX-Request') == 'true':
        return HttpResponse(text, status=403)
    messages.error(request, text)
    parent = _EDIT_PAGE.sub('/', path)
    return redirect(parent if parent != path and parent else (request.META.get('HTTP_REFERER') or '/'))


def guard(request, guest):
    """Called for every request of a PIN-only account: ends the session or refuses what is closed. None = go on."""
    from django.shortcuts import redirect
    path = request.path_info
    problem = session_problem(request, guest)
    if problem:
        link = end_session(request)
        if request.headers.get('HX-Request') == 'true' or path.startswith('/api/'):
            from django.http import HttpResponse
            return HttpResponse(status=401)
        return redirect(return_url(guest, link))
    if (response := _working_time_gate(request, guest)) is not None:
        return response
    if must_change(guest) and not path.startswith(('/plugins/user-pin/guest/change/', '/plugins/user-pin/guest/logout/',
                                                   '/static/', '/media/')):
        return redirect('plugins:netbox_user_pin:guest_change')  # like 'must change password at next logon'
    if areas.switched_off() and not path.startswith(('/plugins/user-pin/guest/', '/static/', '/media/')):
        return redirect('plugins:netbox_user_pin:guest_home')  # switched off by a keeper: only the own page and PIN
    if path.startswith('/plugins/user-pin/guest/') and not path.startswith('/plugins/user-pin/guest/reset/'):
        return None
    if path == '/' or path.startswith('/plugins/user-pin/'):
        return redirect('plugins:netbox_user_pin:guest_home')
    if path.startswith('/logout/'):
        return redirect('plugins:netbox_user_pin:guest_logout')
    if path == OWN_CONFIG and request.method in ('GET', 'PATCH'):
        return None  # the own table columns and preferences (NetBox changes only the config of the signed-in user)
    if path.startswith('/api/') and _drop_down_request(request) and not path.startswith(CLOSED_PATHS):
        return None  # a drop-down of a form field fills itself through the API: the protection decides what it lists
    if path.startswith(('/static/docs', '/api/')):  # documentation and the whole API: never for a PIN-only person
        from .area_guard import denied_response
        return denied_response(request, None, right='view', target=None)
    if path.startswith(('/static/', '/media/', '/htmx/')):
        return None
    if path.startswith(CLOSED_PATHS):
        from .area_guard import denied_response
        return denied_response(request, None, right='view', target=None)
    return None


#
# The page that asks only for the PIN: the person is told by the address of the computer and the PIN
#

COUNT_SECONDS = 3600  # wrong sign-ins are counted by the hour (in the cache NetBox shares between its processes)


def _window():
    """The current hour is a part of the keys of the counters: every hour starts from zero, whatever happened before."""
    return int(time.time() // COUNT_SECONDS)


def _ip_key(address, part='until'):
    return f'userpin-guestpin2-{part}-{address}' + ('' if part == 'until' else f'-{_window()}')


def _number_key(number):
    """The personal number in the keys of the cache (whatever was typed: any length, any characters)."""
    return _hash((number or '').strip().lower())[:32]


def ip_pause(request):
    """Seconds the computer must still wait (wrong PINs from one address, whoever the person is)."""
    address = _client_ip(request)
    until = cache.get(_ip_key(address)) if address else None
    return max(0, int(until - time.time()) + 1) if until and until > time.time() else 0


def _count_up(key):
    """One more in the shared cache; atomic, so attempts sent at the same time are all counted."""
    for _attempt in range(2):
        cache.add(key, 0, COUNT_SECONDS)
        try:
            return max(1, cache.incr(key))
        except ValueError:  # it ended between the two steps: start again
            continue
    return 1


def _wait_of(count):
    """The wait (seconds) after the ``count``-th wrong sign-in by the default rules (0 = none), the last one repeats."""
    step, waits = rules()
    return waits[min(count // step, len(waits)) - 1] if count % step == 0 else 0


def _fail_by_address(request, address, detail, number=None):
    """
    A wrong sign-in counted to the computer: it waits by the steps of the default rules. Without a personal number every
    attempt counts. With one, each NUMBER counts once: who mistypes their own PIN holds nobody else up at a shared
    computer (their attempts are counted to the number itself), but trying one PIN over many numbers slows down.
    """
    if number is not None and not cache.add(f'{_ip_key(address, "number")}-{_number_key(number)}', 1, COUNT_SECONDS):
        if detail:
            service.log_event(PinEventAction.GUEST_FAILED, scope='guest', request=request,
                              detail=f'{detail}, address {address}')
        return
    count = _count_up(_ip_key(address, 'count'))
    if (wait := _wait_of(count)):
        cache.set(_ip_key(address), time.time() + wait, COUNT_SECONDS)
    if detail:  # (a wrong PIN of a known person is in the audit log already)
        service.log_event(PinEventAction.GUEST_FAILED, scope='guest', request=request,
                          detail=f'{detail}, address {address}, attempt {count}')
    step, waits = rules()
    if count % (step * len(waits)) == 0:
        text = _('%(n)d wrong PINs on the PIN-only page from the address %(ip)s.') if number is None else _(
            'Wrong PINs with %(n)d different personal numbers on the PIN-only page from the address %(ip)s.')
        for keeper in areas.keepers():
            service.send_user_mail(keeper, _('Wrong PINs from %(ip)s') % {'ip': address},
                                   text % {'n': count, 'ip': address}, request=request)


def _forgive_address(address, number=None):
    """The right PIN: this person is not counted to the computer any more (the others still are)."""
    if number is None:
        for part in ('until', 'count'):
            cache.delete(_ip_key(address, part))
    elif cache.delete(f'{_ip_key(address, "number")}-{_number_key(number)}'):
        try:
            cache.decr(_ip_key(address, 'count'))
        except ValueError:
            pass


def _wrong_number(request, address, number, pin, detail, checked=False):
    """
    A sign-in that must look like a wrong PIN of an ordinary person, so that nobody learns which numbers exist: an unknown
    number, and an access that cannot be used (disabled, ended, another address, no PIN yet) tried with a wrong PIN.
    The same words, the same waits (counted to the number) and about the same time (``checked``: a PIN check has already
    been spent on this attempt).
    """
    key = f'userpin-guestnumber-{_number_key(number)}'
    until = cache.get(f'{key}-until')
    if until and until > time.time():
        return 'pause', None
    if not checked:
        _spend_a_check(pin)
    if (wait := _wait_of(_count_up(f'{key}-count-{_window()}'))):
        cache.set(f'{key}-until', time.time() + wait, COUNT_SECONDS)
    _fail_by_address(request, address, detail, number=number)
    return 'wrong', None


_dummy_hash = None


def _spend_a_check(pin):
    """The time a PIN check takes, for an attempt that has no PIN to be compared with."""
    global _dummy_hash
    hasher = service._hasher()
    if _dummy_hash is None or hasher.check_needs_rehash(_dummy_hash):
        _dummy_hash = hasher.hash(secrets.token_hex(16))
    try:
        hasher.verify(_dummy_hash, pin or '')
    except Exception:  # noqa: BLE001 - never the right one
        pass


def _usable(guest, request):
    """May the access be used from here at all (whatever the PIN)?"""
    return guest.is_active and guest.user.is_active and ip_allowed(guest, request) and has_pin(guest)


def number_login(request, number, pin):
    """
    Personal number + PIN: ``('ok', guest)`` or the same words as ``pin_only_login``. Why an access cannot be used
    (disabled, ended ...) is told only to who knows its PIN; the block after too many wrong PINs is told to everybody
    (who caused it is waiting for the explanation, and the keepers have the e-mail about it).
    """
    address = _client_ip(request)
    if address is None:
        return 'blocked', None
    if ip_pause(request):
        return 'pause', None
    number = (number or '').strip()
    guest = PinGuest.objects.select_related('user').filter(person_number__iexact=number).first() if number else None
    if guest is None:
        return _wrong_number(request, address, number, pin, 'PIN page, unknown personal number')
    if not _usable(guest, request):
        waiting = (cache.get(f'userpin-guestnumber-{_number_key(number)}-until') or 0) > time.time()
        if waiting or not _pin_matches(guest, pin):
            return _wrong_number(request, address, number, pin, f'PIN page, {guest.user.username} cannot be used now',
                                 checked=has_pin(guest))
    status = check_pin(guest, pin or '', request=request)
    if status == 'ok':
        _forgive_address(address, number)
        return 'ok', PinGuest.objects.select_related('user').get(pk=guest.pk)
    if status == 'wrong':
        _fail_by_address(request, address, '', number=number)
        return 'wrong', None
    if status == 'locked':
        _fail_by_address(request, address, '', number=number)
        return status, guest
    if status in ('disabled', 'ended'):
        return status, guest
    return status, None


def pin_only_login(request, pin, number=''):
    """
    ``('ok', guest)``, ``('wrong', None)``, ``('pause', None)`` or ``('blocked', None)``. The PIN alone tells who the person
    is (it is unique). A wrong PIN cannot be put down to a person, so the computer (its address) waits by the steps of the
    default rules; the last wait repeats and nobody is blocked. The keepers get an e-mail after every full round.
    """
    if (number or '').strip():
        return number_login(request, number, pin)
    if service.get_settings().guest_number_required:
        return 'number', None  # the personal number is a must from now on
    address = _client_ip(request)
    if address is None:
        return 'blocked', None
    if ip_pause(request):
        return 'pause', None
    guest = None
    if pin and len(pin) <= MAX_PIN_LENGTH:
        guest = PinGuest.objects.select_related('user').filter(pin_index__in=crypto.pin_lookups(pin)).first()
    if guest is not None and _pin_matches(guest, pin):
        if guest.revoked:
            return 'disabled', guest  # the right PIN of a disabled account: say who disabled it
        if guest.expires and guest.expires <= timezone.now():
            return 'ended', guest
        if not guest.is_active or not guest.user.is_active or not ip_allowed(guest, request):
            return 'blocked', None
        if guest.blocked:
            return 'locked', None
        if pause_seconds(guest):
            return 'pause', None
        _forgive_address(address)
        _refresh_pin_index(guest, pin)
        guest.failed, guest.retry_after, guest.last_login, guest.last_ip = 0, None, timezone.now(), str(address)
        guest.save(update_fields=['failed', 'retry_after', 'last_login', 'last_ip'])
        return 'ok', guest
    # the person is not known: the computer waits by the same steps (the last wait repeats, nobody is blocked)
    _fail_by_address(request, address, 'PIN page')
    return 'wrong', None


def login_path():
    """The address the people with a PIN only save: ``/<slug>/`` (``BASE_PATH`` of NetBox first, if it has one)."""
    from django.conf import settings as django_settings
    return f'/{django_settings.BASE_PATH}{areas.guest_path()}/'


def return_url(guest, link=''):
    """Where a person goes after signing out / when the session ended: the shared PIN page."""
    return login_path()


#
# A NetBox user may not take the e-mail address of a PIN-only access
#

def email_taken_by_guest(email, user=None):
    """The PIN-only access that uses ``email`` (other than the one of ``user``), or None."""
    email = (email or '').strip()
    if not email:
        return None
    qs = PinGuest.objects.select_related('user').filter(email__iexact=email)
    if user is not None and user.pk:
        qs = qs.exclude(user_id=user.pk)
    return qs.first()


def install_user_email_check():
    """User.clean (forms, REST API, import) refuses an address that a PIN-only access uses."""
    user_model = get_user_model()
    if getattr(user_model, '_userpin_email_check', False):
        return
    original = user_model.clean

    def clean(self):
        original(self)
        guest = email_taken_by_guest(self.email, self)
        if guest is not None:
            raise ValidationError({'email': _(
                'The address %(email)s is used by the PIN-only access %(id)s%(alias)s. Use another address, or delete '
                'that PIN-only access first (User PIN > People with a PIN only).') % {
                    'email': self.email, 'id': guest.user.username,
                    'alias': f' ({guest.alias})' if guest.alias else ''}})

    user_model.clean = clean
    user_model._userpin_email_check = True


#
# E-mails both ways: the person hears about their groups, the administrators about what the person changed
#

def _grant_saved(sender, instance, created, **kwargs):
    """Added to / removed from a group: the person is told (not while the access is still being set up)."""
    guest = PinGuest.objects.select_related('user').filter(user_id=instance.user_id).first()
    if guest is None or not has_pin(guest):
        return
    group = f'{instance.profile.name} ({instance.area.name})'
    if created:
        who = instance.granted_by_name
        what = lambda: _('You were added to the group %(group)s.') % {'group': group}  # noqa: E731
    elif instance.revoked is not None and timezone.now() - instance.revoked < timedelta(minutes=1):
        who = getattr(instance, 'revoked_by_name', '') or instance.granted_by_name
        what = lambda: _('You were removed from the group %(group)s.') % {'group': group}  # noqa: E731
    else:
        return
    actor = get_user_model().objects.filter(username=who).first()
    _say(guest, lambda: (_('Your NetBox access was changed'), _(
        'Hello %(name)s,\n\nthe administrator %(admin)s changed your access to NetBox:\n\n%(what)s') % {
            'name': guest.shown, 'admin': (actor.get_full_name() or actor.username) if actor else who, 'what': what()}))


def install_display():
    """A person with a PIN only is shown as 'UserPIN : personal number' everywhere NetBox prints the user."""
    user_model = get_user_model()
    if getattr(user_model, '_userpin_display', False):
        return
    original = user_model.__str__

    def __str__(self):
        try:
            guest = guest_of(self) if self.pk else None
            if guest is not None and guest.person_number:
                return guest.label
        except Exception:  # noqa: BLE001 - never break a page for a label
            pass
        return original(self)
    user_model.__str__ = __str__
    user_model._userpin_display = True


def install_signals():
    from django.db.models.signals import post_save
    post_save.connect(_grant_saved, sender=AreaGrant, dispatch_uid='userpin_guest_grant_mail')
    from core.models import ObjectChange
    post_save.connect(_change_saved, sender=ObjectChange, dispatch_uid='userpin_guest_change_mail')


def _short(value):
    text = '-' if value in (None, '', [], {}) else str(value)
    return text if len(text) <= 80 else text[:77] + '...'


# parts of the names of the fields whose values are never written to an e-mail or the audit log; compared in small letters
# and without accents ('Heslá' -> 'hesla')
_SECRET_PARTS = ('pass', 'secret', 'token', 'hesl', 'hesiel', 'pwd', 'psk', 'community', 'credential', 'tajn')
_SECRET_WORDS = ('key', 'pin', 'hash')  # in the label of a field only as whole words ('Mapping' is no PIN)


def is_secret_name(name, label=''):
    """Does the field (its key, its label) hold a secret value?"""
    import unicodedata

    def plain(text):
        return unicodedata.normalize('NFKD', str(text or '')).encode('ascii', 'ignore').decode().lower()
    name, label = plain(name), plain(label)
    return (any(word in name for word in _SECRET_PARTS + _SECRET_WORDS) or any(word in label for word in _SECRET_PARTS)
            or bool(set(re.split(r'[^a-z0-9]+', label)) & set(_SECRET_WORDS)))


def _without_secrets(value):
    """Secrets inside a structured value (the data of a config context ...): the values under such a key are hidden."""
    if isinstance(value, dict):
        return {k: '***' if v not in (None, '', [], {}) and is_secret_name(k) else _without_secrets(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_without_secrets(v) for v in value]
    return value


def _named(model, key, value):
    """A related object is stored in the change record as its id: show its name (the id stays when it is gone)."""
    try:
        field = model._meta.get_field(key)
        related = field.related_model if field.is_relation else None
        if related is None or value in (None, '', [], {}):
            return value
        many = isinstance(value, (list, tuple))
        ids = list(value) if many else [value]
        names = {str(o.pk): str(o) for o in related._base_manager.filter(pk__in=ids)}
        shown = [names.get(str(i), str(i)) for i in ids]
        return ', '.join(shown) if many else shown[0]
    except Exception:  # noqa: BLE001 - a name that cannot be found is never a reason to lose the line
        return value


def _label(model_class, key):
    """The name of a field as NetBox shows it (Group, Description ...); a custom field by its label."""
    try:
        field = model_class._meta.get_field(key)
        text = str(getattr(field, 'verbose_name', '') or key)
    except Exception:  # noqa: BLE001
        text = str(key)
    return text[:1].upper() + text[1:]


def _custom_label(name):
    try:
        from extras.models import CustomField
        field = CustomField.objects.filter(name=name).first()
        return str(field.label or field.name) if field else name
    except Exception:  # noqa: BLE001
        return name


def _kind(change):
    """The type of the changed object for a human: 'Tenant'."""
    text = change.changed_object_type.name if change.changed_object_type_id else ''
    return text[:1].upper() + text[1:]


def change_word(change):
    return {'create': _('created'), 'delete': _('deleted')}.get(str(change.action), _('change of parameters'))


def _one_line(text):
    """A name sent with line breaks inside must not break the subject of an e-mail (it would not be sent) nor a record."""
    return ' '.join(str(text or '').split())


def change_headline(who, change):
    """'X001 : created Tenant – name': the subject of the e-mail and the first line of the audit record."""
    return _one_line(f'{who} : {change_word(change)} {_kind(change)} – {change.object_repr}')


def change_rows(change):
    """'* Group: from "-" to "Printers"' for every changed field (created / deleted: every filled one), secrets hidden."""
    before, after = change.prechange_data or {}, change.postchange_data or {}
    model_class = change.changed_object_type.model_class() if change.changed_object_type_id else None
    if model_class is not None:
        before = {k: v if k == 'custom_fields' else _named(model_class, k, v) for k, v in before.items()}
        after = {k: v if k == 'custom_fields' else _named(model_class, k, v) for k, v in after.items()}

    labels = {}

    def label(key, custom=False):
        if (key, custom) not in labels:
            labels[key, custom] = _custom_label(key) if custom else (
                _label(model_class, key) if model_class is not None else str(key))
        return labels[key, custom]

    def secret(key, custom=False):
        return is_secret_name(key, label(key, custom))

    rows = []
    action = str(change.action)
    if action in ('create', 'delete'):
        data = after if action == 'create' else before
        for key in sorted(data):
            if key in ('id', 'last_updated', 'created'):
                continue
            value = data[key]
            custom = key == 'custom_fields' and isinstance(value, dict)
            for name, item in (sorted(value.items()) if custom else [(key, value)]):
                if item in (None, '', [], {}):
                    continue
                rows.append('* ' + _('%(field)s: "%(value)s"') % {
                    'field': label(name, custom), 'value': '***' if secret(name, custom) else _short(
                        _without_secrets(item))})
    elif action == 'update':
        pairs = []
        for key in sorted(set(before) | set(after)):
            if key in ('last_updated', 'created'):
                continue
            if key == 'custom_fields':
                old, new = before.get(key) or {}, after.get(key) or {}
                pairs += [(name, old.get(name), new.get(name), True) for name in sorted(set(old) | set(new))
                          if old.get(name) != new.get(name)]
            elif before.get(key) != after.get(key):
                pairs.append((key, before.get(key), after.get(key), False))
        for key, old, new, custom in pairs:
            if secret(key, custom):
                old = new = '***'
            old, new = _without_secrets(old), _without_secrets(new)
            rows.append('* ' + _('%(field)s: from "%(old)s" to "%(new)s"') % {
                'field': label(key, custom), 'old': _short(old), 'new': _short(new)})
    return rows


def change_block(change):
    """The first bullet (what happened, when) and the bullets of the fields."""
    first = f'* {change_word(change)} {_kind(change)} {_one_line(change.object_repr)} ({timezone.localtime(change.time).strftime("%d.%m.%Y %H:%M")})'
    return [first, *change_rows(change)]


def _send_changes(guest, changes, since, settings):
    recipients = list(areas.keepers())
    creator = get_user_model().objects.filter(username=guest.created_by_name, is_active=True).first()
    if creator is not None and creator not in recipients:
        recipients.insert(0, creator)
    with translation.override(settings.language or 'en'):
        who = (guest.person_number or guest.label) + (f' ({guest.alias})' if guest.alias else '')
        subject = (change_headline(who, changes[0]) if len(changes) == 1 else
                   _('%(id)s : changes (%(n)d)') % {'id': who, 'n': len(changes)})
        body = f'USER PIN : {who}\n\n' + '\n\n'.join('\n'.join(change_block(change)) for change in changes)
    sent = [r.username for r in recipients if service.send_user_mail(r, subject, body)]
    _log(PinEventAction.MAIL_SENT if sent else PinEventAction.MAIL_FAILED, guest,
         detail=f'{len(changes)} change(s) reported to {", ".join(sent) or "nobody (no verified e-mail)"}')


def report_changes(force=False):
    """
    The summary of what each person with a PIN only added, changed or deleted, to the creator and the keepers - every
    ``guest_mail_every`` minutes (the job runs every 5 minutes). With "at every change" the changes go out at once.
    """
    from core.models import ObjectChange
    settings = service.get_settings()
    now = timezone.now()
    for guest in PinGuest.objects.select_related('user'):
        since = guest.changes_mailed or guest.created
        if not mails_changes(guest, settings) or settings.guest_mail_mode == 'each':
            if not guest.changes_mailed or guest.changes_mailed < now:
                guest.changes_mailed = now  # nothing piles up while it is switched off or sent at once
                guest.save(update_fields=['changes_mailed'])
            continue
        if not force and guest.changes_mailed and now - guest.changes_mailed < timedelta(
                minutes=settings.guest_mail_every):
            continue
        changes = list(ObjectChange.objects.filter(user=guest.user, time__gt=since, time__lte=now)
                       .select_related('changed_object_type').order_by('time')[:500])
        if changes:
            _send_changes(guest, changes, since, settings)
        guest.changes_mailed = now
        guest.save(update_fields=['changes_mailed'])


def _change_saved(sender, instance, created, **kwargs):
    """'At every change': the change of a person with a PIN only goes to the administrators right away."""
    if not created or not instance.user_id:
        return
    settings = service.get_settings()
    if settings.guest_mail_mode != 'each':
        return
    guest = PinGuest.objects.select_related('user').filter(user_id=instance.user_id).first()
    if guest is None or not mails_changes(guest, settings):
        return
    pk, guest_pk = instance.pk, guest.pk

    def enqueue():
        # never in the request: SMTP can take seconds per recipient; netbox-rq sends it right away
        try:
            from django_rq import get_queue
            get_queue('default').enqueue(send_change_mail, pk, guest_pk)
        except Exception:  # noqa: BLE001 - no queue: the next summary run is not affected, send it there
            logger.exception('Cannot queue the e-mail of a change')
    transaction.on_commit(enqueue)


def send_change_mail(change_pk, guest_pk):
    """Job of netbox-rq: the e-mail of one change of a person with a PIN only."""
    from core.models import ObjectChange
    change = ObjectChange.objects.select_related('changed_object_type').filter(pk=change_pk).first()
    guest = PinGuest.objects.select_related('user').filter(pk=guest_pk).first()
    if change is not None and guest is not None:
        _send_changes(guest, [change], change.time, service.get_settings())
