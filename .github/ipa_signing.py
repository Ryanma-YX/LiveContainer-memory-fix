"""Expand Xcode entitlement templates before ad-hoc signing and inspect final IPAs."""
import argparse
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import zipfile

VARIABLE = re.compile(r'\$\(([^)]+)\)|\$\{([^}]+)\}')


def expand(value, settings, stack=()):
    if isinstance(value, str):
        def substitute(match):
            name = match.group(1) or match.group(2)
            if name in stack:
                raise ValueError(f'Circular Xcode variable: {name}')
            if name not in settings:
                raise ValueError(f'Unknown Xcode variable: {name}')
            return expand(str(settings[name]), settings, stack + (name,))
        return VARIABLE.sub(substitute, value)
    if isinstance(value, list):
        return [expand(item, settings, stack) for item in value]
    if isinstance(value, dict):
        return {expand(key, settings, stack): expand(item, settings, stack) for key, item in value.items()}
    return value


def assert_resolved(value, location):
    if isinstance(value, str):
        if '$(' in value or '${' in value:
            raise ValueError(f'Unexpanded Xcode variable in {location}: {value}')
    elif isinstance(value, list):
        for item in value:
            assert_resolved(item, location)
    elif isinstance(value, dict):
        for key, item in value.items():
            assert_resolved(key, location)
            assert_resolved(item, f'{location}.{key}')


def read_entitlements(binary):
    if binary[:4] != b'\xcf\xfa\xed\xfe':
        raise ValueError('Expected a thin arm64 Mach-O executable')
    commands = struct.unpack_from('<I', binary, 16)[0]
    offset = 32
    for _ in range(commands):
        command, size = struct.unpack_from('<II', binary, offset)
        if size < 8:
            raise ValueError('Invalid Mach-O load command')
        if command == 0x1D:
            start, signature_size = struct.unpack_from('<II', binary, offset + 8)
            if start + signature_size > len(binary):
                raise ValueError('Code signature extends beyond executable')
            magic, length, count = struct.unpack_from('>III', binary, start)
            if magic != 0xFADE0CC0 or length > signature_size:
                raise ValueError('Invalid signature superblob')
            for index in range(count):
                _, relative = struct.unpack_from('>II', binary, start + 12 + 8 * index)
                blob = start + relative
                blob_magic, blob_size = struct.unpack_from('>II', binary, blob)
                if blob_magic == 0xFADE7171:
                    return plistlib.loads(binary[blob + 8:blob + blob_size])
            return {}
        offset += size
    raise ValueError('Executable has no code signature')


def sign_app(app, settings_file, templates, output):
    entries = json.loads(settings_file.read_text())
    selected = [entry['buildSettings'] for entry in entries if entry.get('target') == 'LiveContainer']
    if len(selected) != 1:
        raise ValueError('Could not identify LiveContainer Release build settings')
    shared_settings = selected[0]
    output.mkdir(parents=True, exist_ok=True)
    bundles = [(app, templates / 'entitlements.xml')]
    for name in ('LiveProcess', 'LaunchAppExtension', 'ShareExtension'):
        bundle = app / 'PlugIns' / f'{name}.appex'
        if bundle.is_dir():
            bundles.append((bundle, templates / name / f'{name}.entitlements'))
    for bundle, template in bundles:
        info = plistlib.loads((bundle / 'Info.plist').read_bytes())
        settings = dict(shared_settings)
        settings['PRODUCT_BUNDLE_IDENTIFIER'] = info['CFBundleIdentifier']
        team = settings.get('DEVELOPMENT_TEAM')
        if not team:
            raise ValueError('Missing ad-hoc placeholder development team')
        # Unsigned archives do not always expose this profile-derived prefix.
        # This matches the conventional placeholder identity of the upstream IPA.
        settings['AppIdentifierPrefix'] = settings.get('AppIdentifierPrefix') or team + '.'
        entitlements = expand(plistlib.loads(template.read_bytes()), settings)
        assert_resolved(entitlements, str(bundle))
        expected_groups = ['group.com.SideStore.SideStore', 'group.com.rileytestut.AltStore']
        if entitlements.get('com.apple.security.application-groups') != expected_groups:
            raise ValueError(f'Unexpected Release App Groups: {bundle}')
        file = output / f'{bundle.name}.entitlements'
        file.write_bytes(plistlib.dumps(entitlements))
        executable = bundle / info['CFBundleExecutable']
        subprocess.run(['ldid', '-S' + str(file), str(executable)], check=True)
        actual = read_entitlements(executable.read_bytes())
        if actual != entitlements:
            raise ValueError(f'Entitlement signature readback mismatch: {bundle}')
        print('Expanded and verified entitlement request:', info['CFBundleIdentifier'])


def verify_ipa(ipa):
    report = []
    with zipfile.ZipFile(ipa) as archive:
        for name in archive.namelist():
            if not name.endswith('/Info.plist'):
                continue
            # Installed bundles, rather than nested frameworks or resource bundles.
            if name != 'Payload/LiveContainer.app/Info.plist' and not re.fullmatch(
                r'Payload/LiveContainer\.app/PlugIns/[^/]+\.appex/Info\.plist', name
            ):
                continue
            info = plistlib.loads(archive.read(name))
            assert_resolved(info, name)
            executable = name[:-len('Info.plist')] + info['CFBundleExecutable']
            entitlements = read_entitlements(archive.read(executable))
            assert_resolved(entitlements, executable)
            groups = entitlements.get('com.apple.security.application-groups', [])
            if 'group.com.SideStore.SideStore' not in groups:
                raise ValueError(f'SideStore App Group request missing: {executable}')
            if name == 'Payload/LiveContainer.app/Info.plist':
                if info['CFBundleIdentifier'] != 'com.kdt.livecontainer':
                    raise ValueError('Main bundle identifier changed')
                if entitlements.get('com.apple.developer.kernel.increased-memory-limit') is not True:
                    raise ValueError('Main Increased Memory Limit request missing')
                if entitlements.get('application-identifier', '').split('.', 1)[-1] != info['CFBundleIdentifier']:
                    raise ValueError('Main application identifier does not match bundle')
                if info.get('ALTAppGroups') != ['group.com.SideStore.SideStore']:
                    raise ValueError('Unexpected SideStore integration App Groups')
            report.append({'bundle_id': info['CFBundleIdentifier'], 'app_groups': groups,
                           'increased_memory_limit_requested': entitlements.get('com.apple.developer.kernel.increased-memory-limit', False)})
    if len(report) != 5:
        raise ValueError(f'Expected main app and four extensions, found {len(report)}')
    return report


def main():
    parser = argparse.ArgumentParser(__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    sign = commands.add_parser('sign')
    sign.add_argument('--app', type=Path, required=True)
    sign.add_argument('--settings', type=Path, required=True)
    sign.add_argument('--templates', type=Path, default=Path('.'))
    sign.add_argument('--output', type=Path, required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('ipa', type=Path)
    verify.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.command == 'sign':
        sign_app(args.app, args.settings, args.templates, args.output)
    else:
        report = verify_ipa(args.ipa)
        text = json.dumps(report, indent=2) + '\n'
        if args.report:
            args.report.write_text(text)
        print(text)


if __name__ == '__main__':
    main()
