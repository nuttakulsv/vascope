#!/bin/bash
set -euo pipefail
umask 077

export GOMAXPROCS=2
export SYFT_CHECK_FOR_APP_UPDATE=false
export GRYPE_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_AUTO_UPDATE=false

if ! command -v python3 >/dev/null 2>&1; then
    echo 'error: python3 is required' >&2
    exit 1
fi

# Python owns process groups, JSON pipes and atomic output files. The shell
# entry point works with the Bash 3.2 shipped by macOS.
exec python3 - "$(cd "$(dirname "$0")" && pwd -P)" "$@" <<'PY'
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

HERE = Path(sys.argv[1])
REPORT_PYTHON = HERE / '.venv/bin/python'
SCANNERS = ('trivy', 'syft', 'grype', 'gitleaks', 'trufflehog', 'semgrep')
REMOTE = ('httpx', 'naabu', 'nmap', 'katana', 'nuclei', 'zap', 'wapiti', 'testssl')
ZAP_BIN = os.environ.get('ZAP_BIN', '/Applications/ZAP.app/Contents/Java/zap.sh')
ZAP_CACHE = HERE / 'cache' / 'zap'  # add-ons refreshed by --update, copied into each run's fresh ZAP home
STALE_DAYS = 3
JAVA_DB = Path(os.environ.get('TRIVY_CACHE_DIR') or Path.home() / (
    'Library/Caches' if sys.platform == 'darwin' else '.cache') / 'trivy') / 'java-db' / 'metadata.json'
LOCAL_STAGES, REMOTE_STAGES = {'trivy', 'grype', 'secrets', 'sast'}, {'network', 'web', 'tls'}
# Rule packs: VAScope's own (rules/, MIT) cover their declared CWEs and the third-party pack fills the gaps.
# opengrep-rules is LGPL-2.1 plus the Commons Clause (no selling): see README before paid use.
VASCOPE_RULES = HERE / 'rules'
SAST_RULES = Path(os.environ.get('VASCOPE_SAST_RULES') or HERE / 'cache' / 'opengrep-rules')
# opengrep (LGPL-2.1 fork of semgrep, no telemetry) follows taint through functions in the same file: on OWASP
# Benchmark that takes VAScope's Java rules from 51 to 75 (BENCHMARK.md). semgrep CE is the fallback.
OPENGREP_OVERRIDE = os.environ.get('VASCOPE_OPENGREP')
OPENGREP = (shutil.which(OPENGREP_OVERRIDE) if OPENGREP_OVERRIDE else
            shutil.which('opengrep') or shutil.which(str(HERE / 'cache' / 'opengrep' / 'opengrep')))
if OPENGREP_OVERRIDE and not OPENGREP:
    sys.exit(f'error: VASCOPE_OPENGREP={OPENGREP_OVERRIDE} is not an executable file')
SAST_BIN = OPENGREP or 'semgrep'
SAST_ENGINE = 'opengrep' if OPENGREP else 'semgrep'
WAPITI_OVERRIDE = os.environ.get('VASCOPE_WAPITI')
WAPITI = (shutil.which(WAPITI_OVERRIDE) if WAPITI_OVERRIDE else
          shutil.which('wapiti') or shutil.which(str(HERE / 'cache' / 'wapiti' / 'bin' / 'wapiti')))
if WAPITI_OVERRIDE and not WAPITI:
    sys.exit(f'error: VASCOPE_WAPITI={WAPITI_OVERRIDE} is not an executable file')
WAPITI_BIN = WAPITI or 'wapiti'
BINARIES = {'zap': ZAP_BIN, 'wapiti': WAPITI_BIN, 'testssl': 'testssl.sh', 'semgrep': SAST_BIN}
SAST_LANGS = ('java', 'kotlin', 'scala', 'javascript', 'typescript', 'python', 'go', 'php', 'csharp', 'ruby',
              'rust', 'c', 'swift')
TARGET_RE = re.compile(r'(?:https?://)?[A-Za-z0-9.-]+(?::\d{1,5})?(?:/\S*)?')
JS_PATH = re.compile(r'(?:[`"\']|\})(/[A-Za-z0-9_\-][A-Za-z0-9_\-./]*'
                     r'(?:\?[A-Za-z0-9_\-]+=[^`"\'\s&]*(?:&[A-Za-z0-9_\-]+=[^`"\'\s&]*)*)?)')
STATIC = re.compile(r'\.(?:m?js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|webp|mp4|webm)(?:\?|$)', re.I)


class UsageError(Exception):
    pass


class ToolError(Exception):
    def __init__(self, message, status='failed'):
        super().__init__(message)
        self.status = status


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        raise UsageError(message)


def terminate_group(process):
    # The leader can exit before a child holding the stdout pipe does.
    def send(sig):
        process.poll()  # Reap an exited leader before killpg (macOS zombies can return EPERM).
        try:
            os.killpg(process.pid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            # The leader may have exited between poll() and killpg(); a zombie in the group also gives EPERM on
            # macOS while the leader lives: signal the leader alone rather than hide the stage's real error
            if process.poll() is None:
                process.send_signal(sig)
                return True
            try:
                os.killpg(process.pid, sig)
                return True
            except ProcessLookupError:
                return False

    if send(signal.SIGTERM):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            process.poll()
            if not send(0):
                break
            time.sleep(0.1)
        send(signal.SIGKILL)
    process.wait()


def run(command, timeout, on_line=None, env=None):
    """Watch the entire process group, including time spent draining stdout."""
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(
            [str(arg) for arg in command], start_new_session=True, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except OSError:
        raise ToolError('could not start command', 'unavailable') from None

    buffer = bytearray()
    try:
        with process.stdout, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ToolError('watchdog deadline exceeded', 'timeout')
                if not selector.select(remaining):
                    continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                buffer.extend(chunk)
                if on_line is not None:
                    lines = buffer.split(b'\n')
                    buffer = lines.pop()
                    for line in lines:
                        on_line(line)
            if on_line is not None and buffer:
                on_line(buffer)
            try:
                exit_code = process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise ToolError('watchdog deadline exceeded', 'timeout') from None
            if exit_code:
                raise ToolError(f'command exited {exit_code}')
        return bytes(buffer) if on_line is None else b''
    except BaseException:
        terminate_group(process)
        raise


@contextmanager
def atomic_output(path):
    # Callers sanitize selected scanner formats before writing to the staging file.
    fd, name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            yield stream
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_json(path, data):
    with atomic_output(path) as stream:
        json.dump(data, stream, ensure_ascii=True, allow_nan=False)
        stream.write('\n')


def parse_json(raw):
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        raise ToolError('invalid JSON output (payload suppressed)') from None


def obj(value):
    if not isinstance(value, dict):
        raise ToolError('unexpected JSON object shape')
    return value


def array(value):
    if not isinstance(value, list):
        raise ToolError('unexpected JSON array shape')
    return value


def fields(record, names):
    """Copy allowlisted scalars only. Never copy an arbitrary nested value."""
    record = obj(record)
    return {key: record[key] for key in names.split()
            if key in record and type(record[key]) in (str, int, float, bool)}


def strings(value):
    return [item for item in array(value or []) if isinstance(item, str)]


def safe_location(value):
    if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ToolError('invalid secret finding location')
    return value


def safe_line(value):
    if type(value) is not int or value < 0:
        raise ToolError('invalid secret finding line number')
    return value


def safe_identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_. +/()-]{1,200}', value):
        raise ToolError('invalid secret detector identifier')
    return value


def sast_configs():
    return [p for lang in SAST_LANGS for p in (VASCOPE_RULES / lang, SAST_RULES / lang) if p.is_dir()]


def sanitize_semgrep(data, rules=VASCOPE_RULES):
    """Allowlist. 'lines', 'metavars', fingerprints and dataflow traces carry source code, and 'message' can
    interpolate matched code (a hard-coded password, say): only the rule id and its static metadata are kept."""
    covered = {}
    for lang, extensions in {'java': ('.java',)}.items():
        covered[extensions] = {cwe for p in (rules / lang).glob('*.yaml')
                               for cwe in re.findall(r'CWE-(\d+)', p.read_text(encoding='utf-8'))}
    results = []
    for r in array(obj(data).get('results')):
        r, extra = obj(r), obj(obj(r).get('extra'))
        md = obj(extra.get('metadata'))
        cwe = strings(md.get('cwe') if isinstance(md.get('cwe'), list) else [md.get('cwe')])
        clean = {
            'check_id': safe_identifier(r.get('check_id')), 'path': safe_location(r.get('path')),
            'line': safe_line(obj(r.get('start')).get('line')),
            'severity': extra.get('severity') if extra.get('severity') in ('ERROR', 'WARNING', 'INFO') else 'INFO',
            'cwe': cwe[:5],
            'confidence': md.get('confidence') if isinstance(md.get('confidence'), str) else None,
            'references': strings(md.get('references'))[:5],
        }
        # The engine can prefix the declared rule id with its config path.
        rule = clean['check_id']
        if not rule.startswith('vascope-') and not rule.rsplit('.', 1)[-1].startswith('vascope-'):
            numbers = set(re.findall(r'CWE-(\d+)', ' '.join(cwe)))
            if any(clean['path'].endswith(exts) and numbers & cwes for exts, cwes in covered.items()):
                continue
        results.append(clean)
    return {'engine': SAST_ENGINE, 'results': results}


def sanitize_gitleaks(data):
    # Description, commit messages and fingerprints can contain source text.
    findings = []
    for finding in array(data if data is not None else []):
        finding = obj(finding)
        clean = {
            'RuleID': safe_identifier(finding.get('RuleID')),
            'File': safe_location(finding.get('File')),
            'StartLine': safe_line(finding.get('StartLine')),
        }
        if 'EndLine' in finding:
            clean['EndLine'] = safe_line(finding['EndLine'])
        findings.append(clean)
    return findings


def sanitize_trufflehog(data):
    data = obj(data)
    # Keep the nested Filesystem shape expected by report.py. Reconstruct it
    # field by field so extra source metadata and raw credentials cannot pass.
    location = obj(obj(obj(data.get('SourceMetadata')).get('Data')).get('Filesystem'))
    clean = {
        'DetectorName': safe_identifier(data.get('DetectorName')),
        'Verified': False,
        'VerificationStatus': 'Not tested',
        'SourceMetadata': {'Data': {'Filesystem': {
            'file': safe_location(location.get('file')),
            'line': safe_line(location.get('line')),
        }}},
    }
    if type(data.get('DetectorType')) is int:
        clean['DetectorType'] = data['DetectorType']
    return clean


def stream_trufflehog(command, path, timeout):
    with atomic_output(path) as stream:
        def consume(line):
            if line.strip():
                clean = sanitize_trufflehog(parse_json(line))
                stream.write(json.dumps(clean, ensure_ascii=True, allow_nan=False) + '\n')
        run(command, timeout, on_line=consume)


def sanitize_trivy(data):
    data = obj(data)
    clean = fields(data, 'SchemaVersion ReportID CreatedAt ArtifactName ArtifactType')
    clean['Results'] = []
    for result in array(data.get('Results') or []):
        r = fields(result, 'Target Class Type')
        r['Vulnerabilities'] = []
        for vulnerability in array(result.get('Vulnerabilities') or []):
            v = fields(vulnerability, 'VulnerabilityID PkgName PkgPath InstalledVersion FixedVersion '
                       'Status SeveritySource PrimaryURL Title Description Severity PublishedDate LastModifiedDate')
            v['CweIDs'] = strings(vulnerability.get('CweIDs'))
            v['References'] = strings(vulnerability.get('References'))
            v['CVSS'] = {source: fields(scores, 'V2Score V2Vector V3Score V3Vector V40Score V40Vector')
                         for source, scores in obj(vulnerability.get('CVSS') or {}).items()
                         if re.fullmatch(r'[a-zA-Z0-9_.-]+', source)}
            r['Vulnerabilities'].append(v)
        r['Misconfigurations'] = [fields(m, 'Type ID Title Description Message Resolution Severity PrimaryURL Status')
                                  for m in array(result.get('Misconfigurations') or [])]
        clean['Results'].append(r)
    return clean


def grype_vulnerability(vulnerability):
    v = fields(vulnerability, 'id namespace severity description dataSource')
    v['urls'] = strings(vulnerability.get('urls'))
    v['fix'] = fields(vulnerability.get('fix') or {}, 'state')
    v['fix']['versions'] = strings((vulnerability.get('fix') or {}).get('versions'))
    v['cvss'] = []
    for score in array(vulnerability.get('cvss') or []):
        c = fields(score, 'version vector source type')
        c['metrics'] = fields(score.get('metrics') or {}, 'baseScore exploitabilityScore impactScore')
        v['cvss'].append(c)
    return v


def sanitize_grype(data):
    matches = []
    for match in array(obj(data).get('matches')):
        artifact = obj(match.get('artifact'))
        a = fields(artifact, 'id name version type language purl')
        a['locations'] = [fields(location, 'path accessPath') for location in array(artifact.get('locations') or [])]
        matches.append({
            'artifact': a,
            'vulnerability': grype_vulnerability(obj(match.get('vulnerability'))),
            'relatedVulnerabilities': [grype_vulnerability(v) for v in array(match.get('relatedVulnerabilities') or [])],
        })
    return {'matches': matches}


def sbom_component(component):
    c = fields(component, 'bom-ref type group name version scope cpe purl')
    # Syft encodes package type, provenance, CPEs and locations as properties.
    # Keep those used by Grype while dropping source text and arbitrary metadata.
    c['properties'] = [fields(p, 'name value') for p in array(component.get('properties') or [])
                       if re.fullmatch(r'syft:(?:package:(?:foundBy|language|type|metadataType)|cpe23|location:\d+:(?:path|accessPath))',
                                       obj(p).get('name', ''))]
    if component.get('components'):
        c['components'] = [sbom_component(child) for child in array(component['components'])]
    return c


def sanitize_sbom(data):
    data = obj(data)
    clean = fields(data, 'bomFormat specVersion serialNumber version')
    clean['components'] = [sbom_component(c) for c in array(data.get('components') or [])]
    if not clean['components']:
        raise ToolError('coverage failure: Syft SBOM contains zero components')
    metadata = obj(data.get('metadata') or {})
    if metadata.get('component'):
        clean['metadata'] = {'component': sbom_component(metadata['component'])}
    return clean


def scan_json(command, timeout, path, sanitizer):
    write_json(path, sanitizer(parse_json(run(command, timeout))))


@contextmanager
def timed_pass(passes, name):
    started = time.monotonic()
    try:
        yield
    finally:
        passes[name] = round(time.monotonic() - started, 1)


def record(tools, name, action, passes=None):
    print(f'{name}: running', flush=True)
    started = time.monotonic()
    status = 'success'
    reason = ''
    try:
        action()
    except ToolError as exc:
        status, reason = exc.status, str(exc)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        status, reason = 'failed', f'output processing failed ({type(exc).__name__}, payload suppressed)'
    duration = round(time.monotonic() - started, 2)
    tools[name] = {'status': status, 'duration_sec': duration}
    if passes:
        tools[name]['passes'] = passes
    print(f'{name}: {status} ({duration:.2f}s)' + (f' - {reason}' if reason else ''), flush=True)
    return status == 'success'


def db_label(stamp):
    day = stamp[:10]
    age = (datetime.now(timezone.utc).date() - datetime.strptime(day, '%Y-%m-%d').date()).days
    if age > STALE_DAYS:
        print(f'warning: vulnerability DB from {day} is {age} days old: run ./scan.sh --update', file=sys.stderr)
    return f'DB {day}' + (f' เก่า {age} วัน' if age > STALE_DAYS else '')


def remote_version(name):
    if name == 'zap':
        jars = sorted(Path(ZAP_BIN).parent.glob('zap-*.jar'))
        if not jars:
            raise ToolError('ZAP jar not found', 'unavailable')
        return jars[-1].stem[4:]

    def ver(*command):
        done = subprocess.run(command, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        found = re.search(r'version:?\s+v?([0-9][\w.]*)', re.sub(r'\x1b\[[0-9;]*m', '', done.stdout + done.stderr), re.I)
        if not found:
            raise ToolError('version not found', 'unavailable')
        return found.group(1)

    version = ver(BINARIES.get(name, name), '--version' if name in ('nmap', 'testssl') else '-version')
    return version + (f" (templates {ver('nuclei', '-tv')})" if name == 'nuclei' else '')


def version_info(name):
    if name == 'wapiti':
        raw = run([WAPITI_BIN, '--version'], 30, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        return safe_identifier(raw.decode().strip().splitlines()[-1].strip())
    if name in REMOTE:
        return remote_version(name)
    commands = {
        'trivy': ['trivy', 'version', '--format', 'json'],
        'syft': ['syft', 'version', '-o', 'json'],
        'grype': ['grype', 'version', '-o', 'json'],
        'gitleaks': ['gitleaks', 'version'],
        'trufflehog': ['trufflehog', '--no-update', '--version'],
        'semgrep': [SAST_BIN, '--version', *([] if OPENGREP else ['--disable-version-check'])],
    }
    raw = run(commands[name], 30)
    if name in ('trivy', 'syft', 'grype'):
        info = obj(parse_json(raw))
        version = safe_identifier(info.get('Version' if name == 'trivy' else 'version'))
    else:
        version = safe_identifier(raw.decode().strip().split()[-1])
        info = {}
    if name == 'semgrep':
        if not sast_configs():
            raise ToolError(f'no rule pack in {SAST_RULES}', 'unavailable')
        packs = sorted({'VAScope' if p.parent == VASCOPE_RULES else p.parent.name for p in sast_configs()})
        version = f"{SAST_ENGINE} {version} (rules: {', '.join(packs)})"
    if name == 'trivy':
        db = info.get('VulnerabilityDB') or {}
        default_cache = (Path.home() / 'Library/Caches' if sys.platform == 'darwin'
                         else Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')))
        cache = Path(os.environ.get('TRIVY_CACHE_DIR', default_cache / 'trivy'))
        if not db.get('UpdatedAt') or not (cache / 'db/trivy.db').is_file():
            raise ToolError('vulnerability DB missing', 'unavailable')
        version += f" ({db_label(db['UpdatedAt'])})"
    elif name == 'grype':
        db = obj(parse_json(run(['grype', 'db', 'status', '-o', 'json'], 30)))
        if not db.get('valid') or not db.get('built') or not Path(db.get('path', '')).is_file():
            raise ToolError('vulnerability DB missing or invalid', 'unavailable')
        version += f" ({db_label(db['built'])})"
    return version


def preflight(names):
    versions, unavailable = {}, {}
    for name in names:
        if shutil.which(BINARIES.get(name, name)) is None:
            unavailable[name] = 'binary missing'
        else:
            try:
                versions[name] = version_info(name)
            except (ToolError, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
                unavailable[name] = 'version or required DB unavailable'
        print(f'{name}: {versions.get(name, unavailable.get(name))}', flush=True)
    if 'grype' in versions and 'syft' in versions:
        versions['grype'] = versions['grype'][:-1] + f", SBOM by syft {versions['syft']})"
    return versions, unavailable


def check_report():
    if not (HERE / 'report.py').is_file() or not os.access(REPORT_PYTHON, os.X_OK):
        raise UsageError('report.py and .venv/bin/python are required')
    try:
        run([REPORT_PYTHON, '-c', 'import openpyxl'], 30)
    except ToolError:
        raise UsageError('report Python cannot import openpyxl') from None


def prepare_output(path):
    # Refuse a symlink or any existing contents (including hidden files).
    if path.is_symlink():
        raise UsageError('output directory must not be a symlink')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir() or any(path.iterdir()):
        raise UsageError('output directory must be empty')
    path.chmod(0o700)
    return path.resolve()


def scan(code, out, selected, targets, auth_ref, active, openapi=None, headers=(), minutes=30, rate=50,
         wapiti_minutes=None, previous=None):
    check_report()
    started = datetime.now().strftime('%Y-%m-%d %H:%M')
    needed = [name for name in SCANNERS if name in selected or
              (name == 'syft' and 'grype' in selected) or
              (name in ('gitleaks', 'trufflehog') and 'secrets' in selected) or
              (name == 'semgrep' and 'sast' in selected)]
    needed += [name for name in REMOTE if
               (name == 'httpx' and selected & {'web', 'tls'}) or
               (name in ('naabu', 'nmap') and 'network' in selected) or
               (name in ('katana', 'zap') and 'web' in selected) or
               (name == 'wapiti' and 'web' in selected and active) or
               (name == 'nuclei' and selected & {'web', 'network'}) or
               (name == 'testssl' and 'tls' in selected)]
    versions, unavailable = preflight(needed)
    out = prepare_output(out)
    if sys.platform == 'darwin' and shutil.which('caffeinate'):  # exits with this process
        subprocess.Popen(['caffeinate', '-i', '-s', '-w', str(os.getpid())], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f'Output: {out}', flush=True)
    tools = {name: {'status': 'skipped', 'duration_sec': 0} for name in (*SCANNERS, *(REMOTE if targets else ()))}
    partial = False

    def stage(name, action, passes=None):
        if name in unavailable:
            tools[name] = {'status': 'unavailable', 'duration_sec': 0}
            print(f'{name}: unavailable - {unavailable[name]}', flush=True)
            return False
        return record(tools, name, action, passes)

    if 'trivy' in selected:
        def trivy():
            # fs reads lock files (package-lock, pnpm-lock, pom.xml...): a normal repo without node_modules.
            # rootfs reads what is installed (node_modules, jars): a built app or release with no lock file.
            # Running both and merging costs seconds; report.py dedupes the overlap.
            common = ['--format', 'json', '--parallel', '2', '--timeout', '15m', '--offline-scan', '--skip-db-update',
                      '--skip-java-db-update', '--skip-check-update', '--skip-version-check', '--disable-telemetry',
                      '--quiet', code]
            merged = sanitize_trivy(parse_json(run(['trivy', 'fs', '--scanners', 'vuln,misconfig', *common], 900)))
            # rootfs reads jars and dies on the first one when the Java DB was never downloaded: leave jars to
            # grype (syft reads their pom.properties without that DB) until --update fetches it
            skip = [] if JAVA_DB.exists() else [a for g in ('jar', 'war', 'ear') for a in ('--skip-files', f'**/*.{g}')]
            if skip:
                print('warning: no Trivy Java DB, jars are checked by grype only: run ./scan.sh --update', file=sys.stderr)
            merged['Results'] += sanitize_trivy(parse_json(run(['trivy', 'rootfs', '--scanners', 'vuln', *skip, *common], 900)))['Results']
            write_json(out / 'trivy.json', merged)
        partial |= not stage('trivy', trivy)

    if 'grype' in selected:
        sbom = out / 'sbom.cdx.json'  # kept: report.py checks it for end-of-life versions
        syft_ok = stage('syft', lambda: scan_json([
            'syft', 'scan', f'dir:{code}', '--select-catalogers', '+javascript-package-cataloger',
            '--parallelism', '2', '--quiet', '-o', 'cyclonedx-json',
        ], 600, sbom, sanitize_sbom))
        if syft_ok:
            partial |= not stage('grype', lambda: scan_json([
                'grype', f'sbom:{sbom}', '--quiet', '-o', 'json',
            ], 900, out / 'grype.json', sanitize_grype))
        else:
            tools['grype'] = {'status': 'failed', 'duration_sec': 0}
            print('grype: failed - coverage failure: no usable Syft SBOM', flush=True)
            partial = True

    if 'secrets' in selected:
        partial |= not stage('gitleaks', lambda: scan_json([
            'gitleaks', 'dir', code, '--no-banner', '--redact=100', '--report-format', 'json',
            '--report-path', '-', '--exit-code', '0', '--timeout', '600', '--log-level', 'error',
        ], 600, out / 'gitleaks.json', sanitize_gitleaks))
        partial |= not stage('trufflehog', lambda: stream_trufflehog([
            'trufflehog', 'filesystem', code, '--json', '--no-verification', '--no-update',
            '--concurrency=2', '--fail-on-scan-errors',
        ], out / 'trufflehog.jsonl', 900))

    if 'sast' in selected:
        engine = [SAST_BIN, 'scan', '--taint-intrafile'] if OPENGREP else \
            ['semgrep', 'scan', '--metrics=off', '--disable-version-check']
        partial |= not stage('semgrep', lambda: scan_json([
            *engine, '--quiet', '--json', '-j', '2',
            '--no-git-ignore',  # scan the folder like the other tools, not only files git tracks
            '--timeout', '30', '--max-memory', '2500', *[a for c in sast_configs() for a in ('--config', c)], code,
        ], 1800, out / 'semgrep.json', sanitize_semgrep))
    coverage = {}
    if targets:
        work = Path(tempfile.mkdtemp(prefix='va-web-'))
        try:
            partial |= not web_and_network(targets, out, work, selected, active, stage, coverage,
                                          openapi, headers, minutes, rate, wapiti_minutes)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    meta = {
        'targets': targets, 'auth_ref': auth_ref, 'active': active, 'coverage': coverage, 'rate': rate,
        'openapi': openapi, 'authenticated': bool(headers),  # header names/values are deliberately not recorded
        'code_path': str(code) if code else None, 'started': started,
        'finished': datetime.now().strftime('%Y-%m-%d %H:%M'),
        'versions': versions, 'tools': tools,
    }
    write_json(out / 'meta.json', meta)

    def report():
        run([REPORT_PYTHON, HERE / 'report.py', out, *(['--previous', previous] if previous else [])], 300)
        if not (out / 'report.xlsx').is_file():
            raise ToolError('report.xlsx missing')

    partial |= not record(tools, 'report', report)
    write_json(out / 'meta.json', meta)
    if tools['report']['status'] == 'success':
        print(f"Report: {out / 'report.xlsx'}", flush=True)
    return 2 if partial else 0


def split(target):
    return urlsplit(target if '://' in target else '//' + target)


def parse_targets(items):
    targets = []
    for item in items:
        item = item.strip()
        if item and not item.startswith('#'):
            if not TARGET_RE.fullmatch(item):
                raise UsageError(f'invalid target: {item[:80]}')
            targets.append(item)
    return targets


def origin(url):
    parts = split(url)
    return parts.scheme, parts.hostname, parts.port or {'http': 80, 'https': 443}.get(parts.scheme)


NUCLEI_KEEP = ('template-id', 'type', 'host', 'port', 'scheme', 'url', 'matched-at', 'matcher-name', 'extractor-name',
               'timestamp', 'is_fuzzing_result', 'fuzzing_method', 'fuzzing_parameter', 'fuzzing_position')
NUCLEI_INFO = ('name', 'severity', 'description', 'remediation', 'reference', 'classification', 'tags')


def sanitize_nuclei(event):
    """Allowlist: curl-command, request, response and meta can carry --header tokens or response secrets."""
    event = obj(event)
    clean = {k: event[k] for k in NUCLEI_KEEP if k in event}
    clean['info'] = {k: v for k, v in obj(event.get('info')).items() if k in NUCLEI_INFO}
    clean['extracted-results'] = [mask_extracted(v) for v in map(str, array(event.get('extracted-results') or []))]
    return clean


def sanitize_wapiti(data, origin):
    """Keep classifications and findings, excluding requests, curl commands and referers carrying auth headers."""
    classes, findings = {}, {}
    for name, items in obj(data['vulnerabilities']).items():
        for item in array(items):
            clean = fields(item, 'method path parameter info level module')
            clean['url'] = origin + clean['path']
            clean['wstg'] = strings(item.get('wstg'))
            clean['heuristic'] = clean.get('module') == 'ldap' or clean.get('info', '').startswith('Possible ')
            if clean.get('info', '').startswith('XPath Injection'):
                label = 'XPath Injection'
                classes[label] = {
                    'desc': 'User input can alter an XPath query and expose or modify its results.',
                    'sol': 'Use parameterized XPath expressions or safely encode user input.',
                    'ref': {"CWE-643: Improper Neutralization of Data within XPath Expressions ('XPath Injection')":
                            'https://cwe.mitre.org/data/definitions/643.html'},
                }
            else:
                label = name
                classification = obj(data['classifications'][name])
                classes[label] = dict(fields(classification, 'desc sol'), ref={
                    k: v for k, v in obj(classification.get('ref') or {}).items() if isinstance(v, str)})
            findings.setdefault(label, []).append(clean)
    return {'classifications': classes, 'vulnerabilities': findings}


def filter_wapiti(data):
    # A confirmed injection explains the changed response; prefer a file error over a page hash change.
    findings = data['vulnerabilities']
    key = lambda item: (item['url'], item.get('parameter'))
    confirmed = {key(item) for name, items in findings.items() for item in items
                 if not item['heuristic'] and (item.get('module') in ('sql', 'exec', 'file') or name == 'XPath Injection')}
    file_errors = {key(item) for items in findings.values() for item in items
                   if item['heuristic'] and item.get('module') == 'file'}
    for name, items in list(findings.items()):
        findings[name] = [item for item in items if not item['heuristic'] or
                          (key(item) not in confirmed and
                           (item.get('module') != 'ldap' or key(item) not in file_errors))]
        if not findings[name]:
            del findings[name]
            del data['classifications'][name]
    return data


SECRETISH = re.compile(r'(?i)pass|secret|token|bearer|basic\s|auth|cookie|session|key|-----BEGIN')


def mask_extracted(value):
    # limit: errs toward masking; short values without a secret-like word (versions, server names) stay as evidence
    if SECRETISH.search(value):
        return f'{value[:4]}…({len(value)} chars)'
    return re.sub(r'\S{20,}', lambda m: m[0][:4] + '…', value)


def directories(urls):
    """/a/b/c.js -> /a, /a/b"""
    found = set()
    for url in urls:
        parts = split(url)
        segments = parts.path.split('/')[1:-1]
        found |= {f'{parts.scheme}://{parts.netloc}/' + '/'.join(segments[:i]) for i in range(1, len(segments) + 1)}
    return found


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # urllib then raises HTTPError (an OSError) instead of following


def scoped_openapi(text, base, allowed):
    """OpenAPI 3 JSON for Nuclei with every server on an authorized origin, or None.

    Server URL variables, external references, callbacks and links are also refused.
    ZAP imports specifications separately, including YAML.
    """
    try:
        spec = json.loads(text)
    except ValueError:
        return None
    if not isinstance(spec, dict) or not str(spec.get('openapi', '')).startswith('3'):
        return None
    def servers(node):
        listed = node.get('servers')
        return [s for s in listed if isinstance(s, dict)] if isinstance(listed, list) else []
    urls, stack = [], [spec]
    while stack:  # servers can also sit on a path or an operation
        node = stack.pop()
        if isinstance(node, dict):
            # an external $ref could be fetched by the loader; callbacks and links describe other hosts' requests
            if not str(node.get('$ref', '#')).startswith('#') or {'callbacks', 'links'} & node.keys():
                return None
            urls += [str(s.get('url', '')) for s in servers(node)]
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    if any('{' in u or origin(urljoin(base, u)) not in allowed for u in urls):
        return None
    spec['servers'] = [{'url': urljoin(base, str(s.get('url', '')))} for s in servers(spec)] or [{'url': base}]
    return spec


def js_endpoints(urls, allowed):
    """Paths quoted in the app's own JS bundles: SPA/API routes a link crawler never clicks to."""
    # limit: regex heuristic, misses paths built at runtime; an OpenAPI import is the upgrade
    found = set()
    # only bundles served by an authorized origin: a CDN's JS would turn into endpoints on the CDN
    for url in sorted(u for u in urls if re.search(r'\.m?js(?:\?|$)', u) and origin(u) in allowed)[:50]:
        base = '{0.scheme}://{0.netloc}'.format(urlsplit(url))
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'va-scan'}), timeout=15) as r:
                body = r.read(5_000_000).decode('utf-8', 'ignore')
        except (OSError, ValueError):
            continue
        for path in JS_PATH.findall(body):
            path = re.sub(r'\$\{[^}]*\}', 'test', path).rstrip('/.')
            if len(path) > 1 and not path.startswith('//') and not STATIC.search(path):
                found.add(base + path)
    return found


def zap_stopped(report):
    """ZAP ends a scan early on its own (heap nearly full ...) and still writes a report: fail the stage, not 0 alerts."""
    stop = json.loads(Path(report).read_text()).get('stoppingInsight')
    if stop:
        raise ToolError(f"ZAP stopped the scan early: {stop.get('description')} {stop.get('statistic')}; "
                        'the report is partial (the scan needs more memory or fewer URLs)')


def run_tolerant(command, timeout, output, env=None):
    """ZAP, Wapiti and testssl may exit non-zero after a scan that did finish: trust the output file, not the code."""
    try:
        run(command, timeout, env=env)
    except ToolError as exc:
        if exc.status == 'timeout' or not Path(output).is_file():
            raise


def wapiti_budget(seconds, modules=3):
    """Wapiti's --max-scan-time bounds only the crawl and the report is written at the very end: without a
    per-module --max-attack-time the attacks run on past the watchdog and leave nothing. The crawl gets a tenth:
    it took 47 s on the Benchmark, its attacks most of an hour."""
    crawl = seconds // 10
    return crawl, (seconds - crawl) // modules


WAPITI_LAUNCHER = '''import runpy, sys
script, headers = sys.argv[1:3]
with open(headers) as stream:
    sys.argv = ['wapiti', *sys.argv[3:], *(a for h in stream.read().splitlines() for a in ('-H', h))]
runpy.run_path(script, run_name='__main__')
'''


def wapiti_argv(script, args, headers_file=None):
    if headers_file is None:
        return [script, *args]
    try:
        with open(script, 'rb') as stream:
            shebang = stream.readline().decode().strip()
        interpreter = Path(shebang[2:])
        if (shebang.startswith('#!') and interpreter.is_absolute() and
                re.fullmatch(r'python(?:\d+(?:\.\d+)*)?', interpreter.name) and
                interpreter.is_file() and os.access(interpreter, os.R_OK | os.X_OK)):
            return [interpreter, '-c', WAPITI_LAUNCHER, script, headers_file, *args]
    except (OSError, UnicodeError):
        pass
    raise ToolError('Wapiti headers cannot be passed safely: a Python console script is required')


def jsonl_into(items):
    return lambda line: line.strip() and items.append(json.loads(line))


def web_and_network(targets, out, work, selected, active, stage, coverage, openapi=None, headers=(), minutes=30, rate=50,
                    wapiti_minutes=None):
    """Authorized remote checks. Without --active nothing sends attack payloads."""
    ok = True
    # --header accepts repeatable command-line arguments. Katana and Nuclei read them from a 0600 file
    # in the work directory, deleted after the run. Wapiti reads the same file through its Python launcher.
    # ZAP gets only the first header through its environment,
    # scoped to the first live target's hostname.
    # httpx only checks that a site is up and gets no header (it cannot read one from a file).
    h = []
    if headers:
        (work / 'headers.txt').write_text('\n'.join(headers) + '\n')
        h = ['-H', work / 'headers.txt']
    (work / 'targets.txt').write_text('\n'.join(targets) + '\n')
    live, hostports, crawled, endpoints, from_js = [], [], set(), [], set()

    if selected & {'web', 'tls'}:
        probes = []

        def httpx():
            run(['httpx', '-l', work / 'targets.txt', '-j', '-silent', '-nc', '-duc', '-fr',
                 '-rl', '20', '-t', '10', '-timeout', '10', '-retries', '1'], 600, on_line=jsonl_into(probes))
            write_json(out / 'httpx.json', [dict(fields(p, 'url final_url host port scheme status_code title webserver'),
                                                 tech=strings(p.get('tech'))) for p in probes])
        ok = stage('httpx', httpx) and ok
        live = sorted({p['url'] for p in probes if isinstance(p.get('url'), str)})
        coverage['live_web'] = len(live)

    if 'network' in selected:
        found, hosts = [], sorted({split(t).hostname for t in targets})
        (work / 'hosts.txt').write_text('\n'.join(hosts) + '\n')
        ok = stage('naabu', lambda: run(['naabu', '-list', work / 'hosts.txt', '-top-ports', '100', '-rate', '300',
                                         '-c', '25', '-j', '-silent', '-duc'], 1200, on_line=jsonl_into(found))) and ok
        ports = {(p.get('host') or p.get('ip'), int(p['port'])) for p in found if p.get('port')}
        ports |= {(split(t).hostname, split(t).port) for t in targets if split(t).port}
        if ports:
            def nmap():
                xml = run(['nmap', '-sV', '-Pn', '-T3', '--version-light', '-p',
                           ','.join(sorted({str(p) for _, p in ports}, key=int)), '-oX', '-',
                           *sorted({h for h, _ in ports})], 1800)
                with atomic_output(out / 'nmap.xml') as stream:
                    stream.write(xml.decode('utf-8', 'replace'))
            ok = stage('nmap', nmap) and ok
        hostports = sorted(f'{h}:{p}' for h, p in ports)
        coverage['open_ports'] = len(hostports)

    if 'web' in selected and live:
        (work / 'live.txt').write_text('\n'.join(live) + '\n')
        ok = stage('katana', lambda: run(['katana', '-list', work / 'live.txt', '-fs', 'fqdn', '-jc', '-d', '3', '-ct', '120s',
                                          '-rl', '30', '-c', '5', '-timeout', '10', '-silent', '-duc', *h], 300,
                                         on_line=lambda line: line.strip() and crawled.add(line.decode().strip()))) and ok
        # Everything later (ZAP import, nuclei DAST, auth headers) sees only URLs on an authorized origin
        allowed = {origin(u) for u in live}
        from_js = {u for u in js_endpoints(crawled | set(live), allowed) if origin(u) in allowed} - crawled
        endpoints = sorted({u for u in crawled if origin(u) in allowed} | from_js)
        (out / 'endpoints.txt').write_text('\n'.join(endpoints) + '\n')
        coverage.update(urls_crawled=len(crawled), endpoints=len(endpoints))

    # The OpenAPI spec, cut to authorized servers, for Nuclei DAST and Wapiti. Only a spec file or an in-scope
    # URL, never sent anywhere else. Built once, so one scanner missing does not leave the other without it.
    if active and openapi and 'web' in selected and live:
        spec = None
        if Path(openapi).is_file():
            spec = scoped_openapi(Path(openapi).read_text(errors='replace'), live[0], allowed)
        elif origin(openapi) in allowed:
            request = urllib.request.Request(openapi, headers={'User-Agent': 'va-scan', **{
                n.strip(): v.strip() for n, _, v in (x.partition(':') for x in headers)}})
            try:  # no redirects: urllib would carry the auth header to wherever they point
                with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as r:
                    spec = scoped_openapi(r.read(20_000_000).decode('utf-8', 'replace'), live[0], allowed)
            except OSError:
                spec = None
        if spec:
            (work / 'openapi.json').write_text(json.dumps(spec))
        else:
            print('note: Nuclei DAST and Wapiti skipped the OpenAPI spec: it needs OpenAPI 3 JSON with every server '
                  'on an authorized origin (ZAP still imports it)', file=sys.stderr)

    if (selected & {'web', 'network'}) and (live or hostports):
        nuclei_passes = {}

        def nuclei():
            findings = []
            base = ['nuclei', '-jsonl', '-or', '-ni', '-duc', '-silent', '-rl', str(rate), '-c', '10', '-bs', '10',
                    '-timeout', '10', '-retries', '1', *h]  # -ni: no OAST callbacks to third-party servers
            # A port that is already a live site is scanned through its URL: listing it twice doubled the main pass
            web_ports = {f'{split(u).hostname}:{split(u).port or (443 if u.startswith("https://") else 80)}' for u in live}
            (work / 'nuclei.txt').write_text('\n'.join(sorted(set(live) | (set(hostports) - web_ports))) + '\n')
            with timed_pass(nuclei_passes, 'main'):
                run([*base, '-l', work / 'nuclei.txt', '-etags', 'dos,intrusive,fuzz'], 3600, on_line=jsonl_into(findings))
            # VAScope's own templates (directory listings ...) cover up to 2,000 site roots, discovered URLs
            # and parent directories combined, sorted by URL.
            paths = sorted(set(live) | set(endpoints) | directories(endpoints))[:2000]
            if paths and (HERE / 'templates').is_dir():
                (work / 'paths.txt').write_text('\n'.join(paths) + '\n')
                with timed_pass(nuclei_passes, 'paths'):
                    run([*base, '-l', work / 'paths.txt', '-t', HERE / 'templates'], 900, on_line=jsonl_into(findings))
            params = [e for e in endpoints if '?' in e]
            if active and params:
                (work / 'dast.txt').write_text('\n'.join(params) + '\n')
                with timed_pass(nuclei_passes, 'dast'):
                    run([*base, '-l', work / 'dast.txt', '-dast'], 3600, on_line=jsonl_into(findings))
            # Nuclei DAST on every operation of the scoped spec too: on the OWASP Benchmark it finds SQL injection
            # ZAP misses (benchmark/)
            if (work / 'openapi.json').is_file():
                with timed_pass(nuclei_passes, 'openapi'):
                    run([*base, '-l', work / 'openapi.json', '-im', 'openapi', '-sfv', '-dast'],
                        max(3600, minutes * 60), on_line=jsonl_into(findings))
            with atomic_output(out / 'nuclei.jsonl') as stream:
                stream.writelines(json.dumps(sanitize_nuclei(f)) + '\n' for f in findings)
        ok = stage('nuclei', nuclei, nuclei_passes) and ok

    if 'web' in selected and live:
        def zap():
            jobs = [{'type': 'spider', 'parameters': {'maxDuration': 3}}]
            if endpoints:
                jobs.append({'type': 'import', 'parameters': {'type': 'url', 'fileName': str(out / 'endpoints.txt')}})
            if openapi:  # NestJS /api-json, Spring /v3/api-docs ...: every documented operation, not just links
                spec = {'apiFile': str(Path(openapi).resolve())} if Path(openapi).is_file() else {'apiUrl': openapi}
                jobs.append({'type': 'openapi', 'parameters': dict(spec, targetUrl=live[0])})
            jobs.append({'type': 'passiveScan-wait', 'parameters': {'maxDuration': 5}})
            if active:
                # ZAP leaves headers and cookies out of the active scan by default; apps read input from both
                # (about half of OWASP Benchmark's tests do), and commercial scanners test them by default
                jobs.append({'type': 'activeScan-config', 'inputVectors': {
                    'httpHeaders': {'enabled': True, 'allRequests': True}, 'cookieData': {'enabled': True}}})
                jobs.append({'type': 'activeScan', 'parameters': {'maxScanDurationInMins': minutes,
                                                                   'maxRuleDurationInMins': max(3, minutes // 10)}})
            jobs.append({'type': 'report', 'parameters': {'template': 'traditional-json', 'reportDir': str(out),
                                                          'reportFile': 'zap'}})
            plan = {'env': {'contexts': [{'name': 'target', 'urls': live,
                                          'includePaths': [re.escape(u) + '.*' for u in live]}],
                            'parameters': {'failOnError': False, 'progressToStdout': False}}, 'jobs': jobs}
            (work / 'zap.yaml').write_text(json.dumps(plan))  # JSON is valid YAML for the Automation Framework
            if (ZAP_CACHE / 'plugin').is_dir():  # newer rules from --update; bundled add-ons are the fallback
                shutil.copytree(ZAP_CACHE / 'plugin', work / 'zaphome' / 'plugin', dirs_exist_ok=True)
            env = None
            if headers:  # ZAP takes one auth header from its environment, sent only to the first target site
                name, _, value = headers[0].partition(':')
                env = dict(os.environ, ZAP_AUTH_HEADER=name.strip(), ZAP_AUTH_HEADER_VALUE=value.strip(),
                           ZAP_AUTH_HEADER_SITE=split(live[0]).hostname)  # host only: ZAP ignores a value with a port
            # systemicLimit: raise ZAP's site-wide alert limit from 5 to 10,000 instances.
            # The Excel report groups alerts by issue and shows evidence from up to three instances.
            # A quarter of the RAM, 1.5-4 GB: at 97% heap ZAP stops the scan and writes a report with no alerts
            ram_mb = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') // 2**20
            heap = min(4096, max(1536, ram_mb // 4))
            run_tolerant([ZAP_BIN, '-cmd', f'-Xmx{heap}m', '-dir', work / 'zaphome', '-config',
                          'alert.systemicLimit=10000', '-autorun', work / 'zap.yaml'],
                         minutes * 60 + 900, out / 'zap.json', env=env)
            zap_stopped(out / 'zap.json')
        ok = stage('zap', zap) and ok

        if active:
            def wapiti():
                merged = {'classifications': {}, 'vulnerabilities': {}}
                seconds = max(300, (wapiti_minutes or minutes) * 60 // len(live))
                crawl, per_module = wapiti_budget(seconds)
                env = dict(os.environ, HOME=str(work), TMPDIR=str(work), PYTHONDONTWRITEBYTECODE='1')
                for i, target in enumerate(live):
                    report = work / f'wapiti{i}.json'
                    # Only the modules that find what ZAP and Nuclei miss on the OWASP Benchmark: LDAP, path traversal
                    # and XPath (sql). exec and xss found nothing new there and exec's blind payloads were the slowest.
                    args = ['-u', target, '--scope', 'folder', '-m', 'sql,file,ldap',
                            '--endpoint', 'http://vascope.invalid/',  # both callback endpoints, never a third-party server
                            '--max-scan-time', str(crawl), '--max-attack-time', str(per_module),
                            '--tasks', str(max(1, min(32, rate // 10))), '-t', '10', '--verify-ssl', '0',
                            '--flush-session', '--store-session', work / 'wapiti-session',
                            '--no-bugreport', '-f', 'json', '-o', report, '-v', '0']
                    if i == 0 and (work / 'openapi.json').is_file():
                        args += ['--swagger', work / 'openapi.json']
                    # Wapiti crawls links and forms itself; seeding what katana found doubled its work on the
                    # Benchmark for nothing. Routes read out of JavaScript bundles (SPAs) it cannot see on its own.
                    for url in sorted(u for u in from_js if origin(u) == origin(target))[:500]:
                        args += ['-s', url]
                    run_tolerant(wapiti_argv(WAPITI_BIN, args, work / 'headers.txt' if headers else None),
                                 seconds + 900, report, env=env)
                    if not report.is_file():
                        raise ToolError('Wapiti report missing')
                    base = '{0.scheme}://{0.netloc}'.format(urlsplit(target))
                    data = sanitize_wapiti(parse_json(report.read_text()), base)
                    merged['classifications'].update(data['classifications'])
                    for name, items in data['vulnerabilities'].items():
                        merged['vulnerabilities'].setdefault(name, []).extend(items)
                write_json(out / 'wapiti.json', filter_wapiti(merged))
            ok = stage('wapiti', wapiti) and ok

    tls = sorted({f'{split(u).hostname}:{split(u).port or 443}' for u in live if u.startswith('https://')} |
                 {hp for hp in hostports if hp.endswith(':443')})
    if 'tls' in selected and tls:
        def testssl():
            merged = []
            for i, hp in enumerate(tls):
                report = work / f'tls{i}.json'
                run_tolerant(['testssl.sh', '--quiet', '--warnings', 'off', '--color', '0', '--connect-timeout', '10',
                              '--openssl-timeout', '10', '--jsonfile', report, hp], 900, report)
                merged += array(parse_json(report.read_text()))
            write_json(out / 'testssl.json', merged)
        ok = stage('testssl', testssl) and ok
    return ok


def self_test():
    canary = 'SYNTHETIC_SECRET_CANARY_382a901e'
    leak = {'RuleID': 'test-rule', 'File': 'app.js', 'StartLine': 3,
            'Secret': canary, 'Match': canary, 'ExtraData': {'nested': [canary]},
            'Description': canary, 'Fingerprint': canary}
    hog = {'DetectorName': 'Test', 'DetectorType': 1, 'Verified': True,
           'Raw': canary, 'RawV2': canary, 'ExtraData': {'nested': [canary]},
           'SecretParts': [canary], 'SourceMetadata': {'Data': {'Filesystem': {
               'file': 'app.js', 'line': 3, 'Secret': canary,
           }, 'Other': {'Raw': canary}}}}

    def emitting(payload):
        return [sys.executable, '-c', f'import sys; sys.stdout.write({payload!r})']

    with tempfile.TemporaryDirectory(prefix='va-self-test-') as temp:
        root = Path(temp)
        scan_json(emitting(json.dumps([leak])), 10, root / 'gitleaks.json', sanitize_gitleaks)
        stream_trufflehog(emitting(json.dumps(hog) + '\n'), root / 'trufflehog.jsonl', 10)
        assert json.loads((root / 'gitleaks.json').read_text()) == [
            {'RuleID': 'test-rule', 'File': 'app.js', 'StartLine': 3}]
        assert json.loads((root / 'trufflehog.jsonl').read_text()) == {
            'DetectorName': 'Test', 'DetectorType': 1, 'Verified': False,
            'VerificationStatus': 'Not tested',
            'SourceMetadata': {'Data': {'Filesystem': {'file': 'app.js', 'line': 3}}},
        }
        for payload in (canary, '{"Raw": "' + canary, json.dumps(dict(hog, DetectorName={'Raw': canary}))):
            for name, action in (
                ('bad.json', lambda p: scan_json(emitting(payload), 10, p, sanitize_gitleaks)),
                ('bad.jsonl', lambda p: stream_trufflehog(emitting(json.dumps(hog) + '\n' + payload), p, 10)),
            ):
                path = root / name
                try:
                    action(path)
                except ToolError:
                    assert not path.exists()
                else:
                    raise AssertionError('invalid secret output accepted')
        event = sanitize_nuclei({'template-id': 't', 'matched-at': 'https://a.test/', 'curl-command': canary,
                                 'request': canary, 'response': canary, 'meta': {'x': canary},
                                 'extracted-results': [canary, 'nginx/1.25', 'Bearer ' + canary,
                                                       '-----BEGIN PRIVATE KEY-----\n' + canary, 'x ' + 'Zq9' * 10],
                                 'info': {'name': 'n', 'x': canary}})
        assert canary not in json.dumps(event) and 'Zq9Zq9Zq9' not in json.dumps(event), event
        assert {'nginx/1.25', 'Apache/2.4.62 (Unix)'} == {mask_extracted('nginx/1.25'),
                                                         mask_extracted('Apache/2.4.62 (Unix)')}
        assert all(canary.encode() not in p.read_bytes() for p in root.iterdir())
        item = {'method': 'GET', 'path': '/api', 'parameter': 'q', 'level': 4, 'wstg': [],
                'http_request': canary, 'curl_command': canary, 'referer': canary}
        raw = {'classifications': {name: {'desc': name, 'sol': 'fix', 'ref': {}, 'extra': canary}
                                   for name in ('SQL Injection', 'LDAP Injection', 'Path Traversal', 'XSS')},
               'vulnerabilities': {
                   'SQL Injection': [dict(item, module='sql', info='SQL Injection'),
                                     dict(item, module='sql', parameter='xpath', info='XPath Injection via q')],
                   'LDAP Injection': [dict(item, module='ldap', info='LDAP Injection', parameter=p)
                                      for p in ('q', 'file', 'other', 'xpath')],
                   'Path Traversal': [dict(item, module='file', info='Possible file disclosure', parameter=p)
                                      for p in ('q', 'file')],
                   'XSS': [dict(item, module='xss', info='XSS', parameter='other')],
               }}
        clean = sanitize_wapiti(raw, 'https://app.test')
        assert canary not in json.dumps(clean)
        assert all(i['heuristic'] for name in ('LDAP Injection', 'Path Traversal') for i in clean['vulnerabilities'][name])
        findings = filter_wapiti(clean)['vulnerabilities']
        assert [i['parameter'] for i in findings['LDAP Injection']] == ['other']
        assert [i['parameter'] for i in findings['Path Traversal']] == ['file']
        assert not findings['SQL Injection'][0]['heuristic'] and not findings['XPath Injection'][0]['heuristic']
        assert findings['XPath Injection'][0]['parameter'] == 'xpath'
        xpath_refs = clean['classifications']['XPath Injection']['ref']
        assert next(iter(xpath_refs)).startswith('CWE-643:')
        assert list(xpath_refs.values()) == ['https://cwe.mitre.org/data/definitions/643.html']
        script = root / 'wapiti'
        script.write_text(f'#!{sys.executable}\n')
        header_file = root / 'headers.txt'
        header_file.write_text(f'Authorization: Bearer {canary}\n')
        argv = wapiti_argv(script, ['-u', 'https://app.test'], header_file)
        assert canary not in ' '.join(map(str, argv)) and '-H' not in argv
        script.write_text('#!/bin/sh\n')
        try:
            wapiti_argv(script, [], header_file)
        except ToolError:
            pass
        else:
            raise AssertionError('unsafe Wapiti launcher accepted')
        assert wapiti_budget(1800) == (180, 540) and sum(wapiti_budget(301, 1)) <= 301
        print('self-test: Wapiti sanitization, heuristic filtering, XPath, time budget and safe header argv passed',
              flush=True)
        rules = root / 'rules'
        (rules / 'java').mkdir(parents=True)
        (rules / 'java' / 'xss.yaml').write_text("rules:\n  - metadata:\n      cwe:\n        - 'CWE-79: XSS'\n",
                                               encoding='utf-8')
        sast = sanitize_semgrep({'results': [{
            'check_id': 'js.hardcoded-secret', 'path': 'a.js', 'start': {'line': 3}, 'extra': {
                'message': f'secret `{canary}`', 'lines': canary, 'metavars': {'$X': {'abstract_content': canary}},
                'severity': 'ERROR', 'metadata': {'cwe': ['CWE-798: Hard-coded Credentials']}}}]}, rules)
        assert canary not in json.dumps(sast) and sast['results'][0]['line'] == 3, sast
        print('self-test: secret canary (plain, nested, malformed JSON, nuclei, semgrep) passed', flush=True)
        sast = sanitize_semgrep({'results': [
            {'check_id': rule, 'path': path, 'start': {'line': 1}, 'extra': {'metadata': {'cwe': cwe}}}
            for rule, path, cwe in (
                ('java.xss', 'a.java', ['CWE-611', 'CWE-79']),
                ('java.xxe', 'a.java', 'CWE-611'),
                ('js.xss', 'a.js', ['CWE-79']),
                ('vascope-java-xss', 'a.java', ['CWE-79']),
                ('rules.java.vascope-java-xss', 'a.java', ['CWE-79']),
            )
        ]}, rules)
        assert [r['check_id'] for r in sast['results']] == [
            'java.xxe', 'js.xss', 'vascope-java-xss', 'rules.java.vascope-java-xss'], sast
        print('self-test: SAST drops covered third-party Java CWEs and keeps XXE, JavaScript and VAScope findings', flush=True)
        allowed = {origin('https://app.test')}
        assert origin('https://app.test:443/api?q=1') in allowed and origin('http://app.test/x') not in allowed
        assert origin('https://cdn.other.test/app.js') not in allowed and origin('https://app.test:8443/') not in allowed
        assert directories(['https://app.test/ftp/a/legal.md?x=1']) == {'https://app.test/ftp', 'https://app.test/ftp/a'}
        api = {'openapi': '3.0.1', 'paths': {'/a': {'get': {}}}}
        assert scoped_openapi(json.dumps(api), 'https://app.test', allowed)['servers'] == [{'url': 'https://app.test'}]
        assert scoped_openapi(json.dumps(dict(api, servers=[{'url': '/v1'}])), 'https://app.test',
                              allowed)['servers'] == [{'url': 'https://app.test/v1'}]
        for bad in ([{'url': 'https://prod.other.test'}], [{'url': '{scheme}://app.test'}]):
            assert scoped_openapi(json.dumps(dict(api, servers=bad)), 'https://app.test', allowed) is None
        nested = dict(api, paths={'/a': {'servers': [{'url': 'http://10.0.0.5'}], 'get': {}}})
        assert scoped_openapi(json.dumps(nested), 'https://app.test', allowed) is None
        remote = dict(api, paths={'/a': {'get': {'responses': {'200': {'$ref': 'http://10.0.0.5/r.json'}}}}})
        assert scoped_openapi(json.dumps(remote), 'https://app.test', allowed) is None
        local = dict(api, paths={'/a': {'get': {'responses': {'200': {'$ref': '#/components/responses/ok'}}}}})
        assert scoped_openapi(json.dumps(local), 'https://app.test', allowed) is not None
        hook = dict(api, paths={'/a': {'post': {'callbacks': {'x': {}}}}})
        assert scoped_openapi(json.dumps(hook), 'https://app.test', allowed) is None
        assert scoped_openapi('openapi: 3.0.1', 'https://app.test', allowed) is None
        import http.server
        import threading

        class Redirecting(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:9/elsewhere')
                self.end_headers()

            def log_message(self, *args):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Redirecting)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:  # the spec fetch carries the auth header: a redirect must stop it, not be followed
            urllib.request.build_opener(NoRedirect).open(f'http://127.0.0.1:{server.server_port}/spec', timeout=5)
            raise AssertionError('redirect followed')
        except urllib.error.HTTPError as e:
            assert e.code == 302
        finally:
            server.shutdown()
        print('self-test: endpoint scope keeps only authorized origins; spec fetch refuses redirects', flush=True)

        # A child ignoring TERM forces escalation to KILL even after its parent
        # exits. A pipe reports the child's PID without creating a raw log.
        child_pid = []
        sleeper = '''import signal, subprocess, sys, time
child = subprocess.Popen([sys.executable, '-c', 'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)'])
print(child.pid, flush=True)
time.sleep(120)
'''
        tools = {}
        record(tools, 'watchdog', lambda: run([sys.executable, '-c', sleeper], 1,
                                              on_line=lambda line: child_pid.append(int(line))))
        assert tools['watchdog']['status'] == 'timeout' and len(child_pid) == 1
        deadline = time.monotonic() + 5
        while True:
            try:
                os.kill(child_pid[0], 0)
            except ProcessLookupError:
                break
            if time.monotonic() >= deadline:
                raise AssertionError('watchdog child process survived')
            time.sleep(0.1)
        write_json(root / 'meta.json', {'tools': tools})
        assert json.loads((root / 'meta.json').read_text())['tools']['watchdog']['status'] == 'timeout'
        print('self-test: watchdog killed child process group and recorded timeout', flush=True)
        write_json(root / 'zap.json', {'site': []})
        zap_stopped(root / 'zap.json')
        write_json(root / 'zap.json', {'site': [], 'stoppingInsight': {'key': 'insight.memory.usage',
                                                                       'description': 'Percentage of memory used',
                                                                       'statistic': 97}})
        tools = {}
        record(tools, 'zap', lambda: zap_stopped(root / 'zap.json'))
        assert tools['zap']['status'] == 'failed', tools
        print('self-test: a ZAP scan stopped early is a failed stage', flush=True)
    return 0


def main():
    parser = Parser(prog='scan.sh',
                    description='Vulnerability assessment covering dependencies, secrets, config, source code, web, network and TLS',
                    allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true', help='check binaries, versions and local databases')
    modes.add_argument('--update', action='store_true',
                       help='refresh vulnerability databases, Nuclei templates and ZAP add-ons (network required)')
    modes.add_argument('--self-test', action='store_true',
                       help='test secret sanitization, SAST and Wapiti filtering, endpoint and OpenAPI scope, the watchdog, '
                            'and stopped ZAP scans')
    parser.add_argument('--code', type=Path, help='local source directory')
    parser.add_argument('--out', type=Path, help='empty output directory (default out/<UTC timestamp>)')
    parser.add_argument('--only', help='comma-separated subset of trivy,grype,secrets,sast,network,web,tls')
    parser.add_argument('--target', action='append', default=[], help='URL or host in authorized scope (repeatable)')
    parser.add_argument('--scope', type=Path, help='file with one target per line (# comments allowed)')
    parser.add_argument('--auth-ref', help='written authorization reference; required for any target')
    parser.add_argument('--active', action='store_true', help='also send attack payloads: ZAP active scan, nuclei DAST, Wapiti')
    parser.add_argument('--openapi', help='OpenAPI/Swagger spec (URL or file) for ZAP to import every API operation')
    parser.add_argument('--active-minutes', type=int, default=30, metavar='N',
                        help='ZAP active-scan time limit in minutes (default 30, range 5 to 1440); '
                             'also sets the Nuclei OpenAPI timeout (minimum 60 minutes) and Wapiti scan time '
                             '(split across live targets, minimum 5 minutes per target)')
    parser.add_argument('--wapiti-minutes', type=int, metavar='N',
                        help='Wapiti scan time instead of --active-minutes (range 5 to 1440). Large apps need more '
                             'than 30; ZAP stays at --active-minutes, since a longer ZAP scan needs more memory')
    parser.add_argument('--rate', type=int, default=50, metavar='N',
                        help='Nuclei requests per second (default 50, range 1 to 1000). Higher rates are for lab or staging '
                             'targets. Keep the default on client production systems unless the owner agrees.')
    parser.add_argument('--previous', type=Path, metavar='XLSX',
                        help='earlier report.xlsx of the same scope: the report then marks each finding still '
                             'found, new, fixed or not checked, and keeps the reviewer statuses')
    parser.add_argument('--header', action='append', default=[],
                        help='"Name: value" (repeatable command-line argument, e.g. a bearer token); '
                             'Katana, Nuclei and Wapiti read headers from a temporary file, ZAP takes only the first '
                             'via its environment, scoped to the first live target hostname')
    args = parser.parse_args(sys.argv[2:])
    if args.check or args.update or args.self_test:
        if args.code is not None or args.out is not None or args.only is not None:
            raise UsageError('--check, --update and --self-test are standalone modes')
        if args.self_test:
            return self_test()
        if args.check:
            check_report()
            _, unavailable = preflight((*SCANNERS, *REMOTE))
            print('report: .venv/bin/python + openpyxl available', flush=True)
            return 1 if unavailable else 0
        if not all(shutil.which(name) for name in ('trivy', 'grype')):
            raise UsageError('--update requires trivy and grype')
        tools = {}
        trivy_ok = record(tools, 'trivy DB update', lambda: run([
            'trivy', 'image', '--download-db-only', '--skip-version-check', '--disable-telemetry', '--quiet',
        ], 900)) and record(tools, 'trivy Java DB update', lambda: run([
            'trivy', 'image', '--download-java-db-only', '--skip-version-check', '--disable-telemetry', '--quiet',
        ], 3600))  # about 1 GB on first download
        grype_ok = record(tools, 'grype DB update', lambda: run(['grype', 'db', 'update'], 900))
        # Scans run with -duc / a throwaway ZAP home, so new CVE templates and rules arrive only through here.
        nuclei_ok = record(tools, 'nuclei templates update', lambda: run(['nuclei', '-ut', '-duc', '-silent'], 900))
        zap_ok = record(tools, 'ZAP add-ons update', lambda: run([ZAP_BIN, '-cmd', '-dir', ZAP_CACHE, '-addonupdate'], 900))
        if not sast_configs():
            print(f'note: no SAST rule pack in {SAST_RULES}; see README "SAST rules" (license choice is yours)')
        if not OPENGREP:
            print('note: opengrep not found, SAST falls back to semgrep CE (lower precision); see README "SAST rules"')
        return 0 if trivy_ok and grype_ok and nuclei_ok and zap_ok else 2

    targets = parse_targets(args.target + (args.scope.read_text().splitlines() if args.scope else []))
    if args.code is None and not targets:
        raise UsageError('give --code DIR and/or --target/--scope')
    if args.code is not None and not args.code.is_dir():
        raise UsageError('--code must identify an existing local directory')
    if targets and not (args.auth_ref or '').strip():
        raise UsageError('--auth-ref is required: scan only targets you have written permission to test')
    if args.active and not targets:
        raise UsageError('--active needs --target or --scope')
    if not 5 <= args.active_minutes <= 1440:
        raise UsageError('--active-minutes expects 5 to 1440')
    if args.wapiti_minutes is not None and not 5 <= args.wapiti_minutes <= 1440:
        raise UsageError('--wapiti-minutes expects 5 to 1440')
    if not 1 <= args.rate <= 1000:
        raise UsageError('--rate expects 1 to 1000')
    if (args.openapi or args.header) and not targets:
        raise UsageError('--openapi and --header need --target or --scope')
    if args.previous is not None and not args.previous.is_file():
        raise UsageError('--previous must name an existing report.xlsx')
    if any(not re.fullmatch(r'[A-Za-z0-9-]+:\s*\S.*', h) for h in args.header):
        raise UsageError('--header expects "Name: value"')
    local = LOCAL_STAGES if shutil.which(SAST_BIN) and sast_configs() else LOCAL_STAGES - {'sast'}
    default = (local if args.code else set()) | (REMOTE_STAGES if targets else set())
    selected = default if args.only is None else set(args.only.split(','))
    if not selected or not selected <= LOCAL_STAGES | REMOTE_STAGES:
        raise UsageError('--only expects trivy,grype,secrets,sast,network,web,tls (comma-separated)')
    if selected & LOCAL_STAGES and args.code is None or selected & REMOTE_STAGES and not targets:
        raise UsageError('--only selects a stage whose input (--code or targets) is missing')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out = args.out if args.out is not None else HERE / 'out' / stamp
    return scan(args.code.resolve() if args.code else None, out.absolute(), selected, targets,
                (args.auth_ref or '').strip() or None, args.active, args.openapi, tuple(args.header),
                args.active_minutes, args.rate, args.wapiti_minutes,
                args.previous.resolve() if args.previous else None)


def interrupted(signum, frame):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, interrupted)
try:
    sys.exit(main())
except UsageError as exc:
    print(f'error: {exc}', file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, ToolError, AssertionError, KeyboardInterrupt):
    print('error: operation failed or interrupted (payload suppressed)', file=sys.stderr)
    sys.exit(1)
PY
