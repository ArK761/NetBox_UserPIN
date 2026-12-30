"""3.3.4: the line for local_requirements.txt under the version, made from what is installed, and the check of the file."""
import json
import tempfile
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase

from netbox_user_pin import __version__, build

from . import test_areas as ta
from .test_pin import admin_login

COMMIT = '582b1fd0a956efbf026c190cf1660c266e9f3f9c'
START = 'netbox-user-pin @ git+https://github.com/ArK761/NetBox_UserPIN.git@'


def installed(asked, commit=COMMIT):
    record = json.dumps({'url': 'https://user:pw@github.com/x', 'vcs_info': {
        'vcs': 'git', 'commit_id': commit, **({'requested_revision': asked} if asked else {})}}) if commit else None
    return mock.patch('importlib.metadata.distribution', return_value=mock.Mock(read_text=lambda name: record))


class Base:
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / 'local_requirements.txt'
        path = mock.patch.object(build, 'requirements_path', return_value=self.file)
        tag = mock.patch('netbox_user_pin.templatetags.userpin_tags.requirements_path', return_value=self.file)
        for patch in (path, tag):
            patch.start()
            self.addCleanup(patch.stop)
        self.forget()
        self.addCleanup(self.forget)

    def forget(self):
        build.plugin_build.cache_clear()
        build.installed_ref.cache_clear()


class RequirementLineTest(Base, SimpleTestCase):

    def test_the_line_brings_back_what_is_installed(self):
        for asked, commit, ref in ((__version__, COMMIT, __version__), ('582b1fd', COMMIT, '582b1fd'),
                                   ('main', COMMIT, COMMIT), ('', COMMIT, COMMIT), ('', '', __version__)):
            self.forget()
            with installed(asked, commit):
                self.assertEqual(build.requirement_line(), START + ref, asked)

    def state(self, text):
        self.file.write_text(text)
        return build.requirements_state()

    def test_the_state_of_the_file(self):
        right, old = START + __version__, START + '2.0.0'
        with installed(__version__):
            self.assertEqual(build.requirements_state(), ('missing', []))  # no file
            for text, state in (
                    ('netbox-qrcode\n', ('missing', [])), (f'# {right}\n', ('missing', [])),
                    ('netbox-user-pin-other==1.0\n', ('missing', [])),
                    (f'netbox-qrcode\n{right}\n', ('ok', [right])), (f'{right}  # PIN\n', ('ok', [right])),
                    (START + COMMIT[:7], ('ok', [START + COMMIT[:7]])), (START + COMMIT, ('ok', [START + COMMIT])),
                    (old, ('other', [old])), (f'{right}\n{old}\n', ('other', [right, old])),
                    ('netbox-user-pin==3.0.0', ('other', ['netbox-user-pin==3.0.0']))):
                self.assertEqual(self.state(text), state, text)

    def test_a_tag_is_not_right_when_a_commit_is_installed(self):
        with installed('582b1fd'):  # nobody knows whether the tag exists and leads to the same commit
            self.assertEqual(self.state(START + __version__)[0], 'other')
            self.assertEqual(self.state(START + '582b1fd')[0], 'ok')

    def test_a_password_in_the_address_is_not_shown(self):
        with installed(__version__):
            state, lines = self.state('netbox-user-pin @ git+https://me:tajne@github.com/ArK761/NetBox_UserPIN.git@1.0.0')
        self.assertEqual((state, lines), (
            'other', ['netbox-user-pin @ git+https://***@github.com/ArK761/NetBox_UserPIN.git@1.0.0']))

    def test_a_file_that_cannot_be_read_says_nothing(self):
        with mock.patch.object(Path, 'read_text', side_effect=PermissionError):
            self.assertEqual(build.requirements_state(), ('unknown', []))


class RequirementBadgeTest(Base, ta.AreaTestCase):

    def page(self):
        return self.client.get('/plugins/user-pin/')

    def test_an_administrator_sees_the_line_and_the_state(self):
        with installed(__version__):
            admin_login(self.client, self.owner1)
            self.assertContains(self.page(), START + __version__)
            self.assertContains(self.page(), 'WRONG – the line is missing')
            self.file.write_text(START + '2.0.0')
            self.assertContains(self.page(), 'WRONG – local_requirements.txt has another line')
            self.assertContains(self.page(), START + '2.0.0')
            self.assertContains(self.page(), START + __version__)
            self.file.write_text(START + __version__)
            self.assertContains(self.page(), 'OK – local_requirements.txt is set correctly')
            self.assertNotContains(self.page(), 'WRONG')

    def test_nobody_else_sees_it(self):
        self.login(get_user_model().objects.create_user('plain', 'p@example.com'))
        self.assertNotContains(self.page(), 'local_requirements.txt')
