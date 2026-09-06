"""Capability checks. Never install tools or change the global Xcode selection."""
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

BUNDLE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
TOOLS = BUNDLE / "simulator" / "tools"
XCODE_URL = "https://apps.apple.com/app/xcode/id497799835"
RUNTIME_URL = "https://developer.apple.com/documentation/xcode/downloading-and-installing-additional-xcode-components"


def tool(name):
    for candidate in (TOOLS / name, Path('/opt/homebrew/bin') / name,
                      Path('/usr/local/bin') / name):
        if os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def command(args, env=None, timeout=20):
    return subprocess.run(args, env=env, capture_output=True, text=True,
                          timeout=timeout, check=False)


def developer_dir():
    explicit = os.environ.get('DEVELOPER_DIR')
    if explicit:
        return str(Path(explicit) / 'Contents/Developer') if explicit.endswith('.app') else explicit
    selected = command(['xcode-select', '-p']).stdout.strip()
    if (Path(selected) / 'usr/bin/xcodebuild').exists():
        return selected
    # CLT can be selected even though full Xcode is installed. Use it only in
    # our child-process environment; do not run sudo xcode-select on the Mac.
    candidates = sorted(Path('/Applications').glob('Xcode*.app/Contents/Developer'),
                        key=lambda p: (p.parent.parent.name != 'Xcode.app', str(p)))
    return str(candidates[0]) if candidates else selected


def environment():
    env = dict(os.environ)
    env['DEVELOPER_DIR'] = developer_dir()
    env['PATH'] = f"{TOOLS}:/opt/homebrew/bin:/usr/local/bin:" + env.get('PATH', '')
    return env


def version(value):
    return tuple(int(n) for n in re.findall(r'\d+', value))


def inspect():
    import json
    checks = []

    def check(code, ready, title, hint='', url=None):
        checks.append(dict(code=code, ready=ready, title=title, hint=hint, url=url))

    supported = platform.system() == 'Darwin' and platform.machine() == 'arm64'
    check('apple-silicon', supported, 'Apple Silicon Mac',
          'Local preview requires a Mac with an Apple M-series chip.')
    info = dict(ok=True, protocolVersion=1, ready=False, checks=checks,
                xcodeVersion=None, runtimes=[], devices=[], capabilities={'camera': False})
    if not supported:
        return info
    check('macos', version(platform.mac_ver()[0]) >= (14,), 'macOS 14 or newer',
          'Botflow Companion requires macOS Sonoma 14 or newer on Apple Silicon.')
    try:
        env = environment()
        xc = command(['xcodebuild', '-version'], env)
        full = xc.returncode == 0 and 'Xcode' in xc.stdout
        check('xcode', full, 'Full Xcode installation',
              'Install Xcode, open it once, and accept its license. Command Line Tools alone do not include Simulator.', XCODE_URL)
        if not full:
            return info
        info['xcodeVersion'] = xc.stdout.splitlines()[0]
        first = command(['xcodebuild', '-checkFirstLaunchStatus'], env)
        check('xcode-setup', first.returncode == 0, 'Xcode setup completed',
              'Open Xcode and finish installing its required components and accepting its license.')
        runtime = command(['xcrun', 'simctl', 'list', 'runtimes', '--json'], env)
        runtimes = [r for r in json.loads(runtime.stdout or '{}').get('runtimes', [])
                    if r.get('isAvailable') and '.iOS-' in r['identifier']]
        runtimes.sort(key=lambda r: version(r['version']), reverse=True)
        info['runtimes'] = [dict(id=r['identifier'], name=r['name'], version=r['version']) for r in runtimes]
        check('runtime', bool(runtimes), 'iOS simulator runtime',
              'In Xcode → Settings → Components (Platforms in some versions), download an iOS simulator runtime compatible with this Xcode.', RUNTIME_URL)
        device_types = json.loads(command(['xcrun', 'simctl', 'list', 'devicetypes', '--json'], env).stdout)
        info['devices'] = [dict(id=d['identifier'], name=d['name'], family=d.get('productFamily'))
                           for d in device_types.get('devicetypes', []) if d.get('productFamily') in ('iPhone', 'iPad')]
        check('xcodegen', bool(tool('xcodegen')), 'Project builder',
              'Install XcodeGen with Homebrew: brew install xcodegen', 'https://github.com/yonaskolb/XcodeGen')
        check('idb', bool(tool('idb_companion')), 'Simulator controls',
              'Install simulator controls with Homebrew: brew tap facebook/fb && brew install idb-companion', 'https://fbidb.io/docs/installation/')
    except Exception as exc:
        check('tooling', False, 'Xcode tools are responding',
              f'Open Xcode and complete setup, then check again. {str(exc)[:180]}')
    info['ready'] = all(c['ready'] for c in checks)
    return info
