"""Installed version and, for an installation from git, the commit (shown as a badge on the plugin pages)."""
import json
import re
from functools import lru_cache
from importlib import metadata
from pathlib import Path


@lru_cache(maxsize=1)
def plugin_build():
    """{"version", "commit", "short"}; the commit comes from pip's record of an installation from a git URL."""
    from . import __version__

    version, commit = __version__, ''
    try:
        distribution = metadata.distribution('netbox-user-pin')
        direct_url = distribution.read_text('direct_url.json')
        commit = (json.loads(direct_url).get('vcs_info') or {}).get('commit_id', '') if direct_url else ''
    except Exception:
        pass
    return {'version': version, 'commit': commit, 'short': commit[:7]}


REPOSITORY = 'https://github.com/ArK761/NetBox_UserPIN.git'


@lru_cache(maxsize=1)
def installed_ref():
    """What pip was asked for (a tag, a commit), so that the same thing can be installed again; a branch -> its commit."""
    build = plugin_build()
    asked = ''
    try:
        direct_url = metadata.distribution('netbox-user-pin').read_text('direct_url.json')
        asked = (json.loads(direct_url).get('vcs_info') or {}).get('requested_revision') or '' if direct_url else ''
    except Exception:  # noqa: BLE001 - no record of pip: the version of the code
        pass
    commit = build['commit']
    if asked == build['version'] or (len(asked) >= 7 and commit.startswith(asked.lower())):
        return asked
    return commit or build['version']


def requirement_line():
    """The line of NetBox's local_requirements.txt that brings back exactly this version at the next upgrade of NetBox."""
    return f'netbox-user-pin @ git+{REPOSITORY}@{installed_ref()}'


def requirements_path():
    from django.conf import settings
    return Path(settings.BASE_DIR).parent / 'local_requirements.txt'


def requirements_state():
    """
    ``(state, ref)`` of the line in local_requirements.txt: 'ok', 'other' (another version, ``ref`` says which), 'missing'
    or 'unknown' (the file cannot be read). Only the version is ever shown: the line may hold a password of a repository.
    """
    try:
        text = requirements_path().read_text(encoding='utf-8', errors='replace')
    except FileNotFoundError:
        return 'missing', ''
    except OSError:
        return 'unknown', ''
    refs = []
    for line in text.splitlines():
        line = re.split(r'(?:^|\s)#', line, maxsplit=1)[0].strip()
        if not re.match(r'netbox[-_.]user[-_.]pin(?![\w.-])', line, re.I) and 'netbox_userpin.git' not in line.lower():
            continue
        found = re.search(r'\.git@([^@\s#]+)', line) or re.search(r'==\s*([^\s,;]+)', line)
        refs.append(found.group(1) if found else '')
    if not refs:
        return 'missing', ''
    build = plugin_build()
    for ref in refs:
        same = ref in (installed_ref(), build['version']) or (len(ref) >= 7 and build['commit'].startswith(ref.lower()))
        if not same:
            return 'other', ref
    return 'ok', refs[0]
