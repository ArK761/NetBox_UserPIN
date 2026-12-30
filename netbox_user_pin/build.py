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


def _shown(line):
    """The line as it is in the file, without the name and password an address may hold (https://user:pw@github.com)."""
    return re.sub(r'(://)[^/@\s]+@', r'\1***@', line)


def requirements_state():
    """
    ``(state, lines)`` of the plugin in local_requirements.txt: 'ok' (exactly what is installed), 'other' (``lines``: what is
    there instead), 'missing' or 'unknown' (the file cannot be read).
    """
    try:
        text = requirements_path().read_text(encoding='utf-8', errors='replace')
    except FileNotFoundError:
        return 'missing', []
    except OSError:
        return 'unknown', []
    lines, right = [], True
    commit = plugin_build()['commit']
    for line in text.splitlines():
        line = re.split(r'(?:^|\s)#', line, maxsplit=1)[0].strip()
        if not re.match(r'netbox[-_.]user[-_.]pin(?![\w.-])', line, re.I) and 'netbox_userpin.git' not in line.lower():
            continue
        lines.append(_shown(line))
        found = re.search(r'\.git@([^@\s#]+)', line)
        ref = found.group(1) if found else ''
        # the same tag / commit as installed; a tag of another installation may lead elsewhere, or not exist at all
        right = right and bool(ref) and (ref == installed_ref() or (len(ref) >= 7 and commit.startswith(ref.lower())))
    if not lines:
        return 'missing', []
    return ('ok' if right and len(lines) == 1 else 'other'), lines
