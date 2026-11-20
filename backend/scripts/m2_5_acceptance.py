#!/usr/bin/env python3
"""DEPSCOPE M2.5 final local acceptance (standard library only).

Creates ONE real scan of the preconfigured trusted workspace. It never changes
sources, clones repositories, prints tokens or logs raw findings. The results
are verified against the owner-scoped API / persisted PostgreSQL views.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class AcceptanceError(Exception):
    pass


def ensure_loopback(base):
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1') or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
        raise AcceptanceError('demo URL must be a loopback-only HTTP origin')
    return base.rstrip('/')


def require(condition, message):
    if not condition:
        raise AcceptanceError(message)


def validate_report(analysis):
    require(analysis.get('schema_version') == 'm2.3-v1', 'unexpected analysis schema')
    require(analysis.get('source_schema_version') == 'm2.2-v1', 'unexpected source schema')
    require(analysis.get('scanner_status') in ('completed', 'partial'), 'scanner was not successful')
    summary = analysis.get('summary', {})
    findings = analysis.get('findings', [])
    require(isinstance(findings, list), 'analysis findings are not a list')
    source = summary.get('source_findings')
    processed = summary.get('processed_findings')
    require(isinstance(source, int) and isinstance(processed, int), 'invalid summary counts')
    require(source >= processed == len(findings), 'source/processed counts disagree')
    require(summary.get('collapsed_duplicates') == source - processed, 'duplicate count disagrees')
    severities = Counter(f.get('severity') for f in findings)
    priorities = Counter(f.get('priority') for f in findings)
    require(dict(severities) == {k: v for k,v in summary.get('severity_counts', {}).items() if v}, 'severity counts disagree')
    require(dict(priorities) == {k: v for k,v in summary.get('priority_counts', {}).items() if v}, 'priority counts disagree')
    have_fix = sum(bool(f.get('fixed_versions')) for f in findings)
    require(have_fix == summary.get('with_reported_fix'), 'reported fixes count disagrees')
    require(len({f.get('id') for f in findings}) == len(findings), 'duplicate processed IDs')
    for f in findings:
        require(bool(f.get('source_finding_ids')), 'missing source finding traceability')
        require(f.get('priority') == {'CRITICAL':'P1','HIGH':'P2','MEDIUM':'P3','LOW':'P4','INFO':'P5','UNKNOWN':'REVIEW'}.get(f.get('severity')), 'invalid severity priority mapping')
        if f.get('fixed_version'):
            require(f['fixed_version'] in f.get('fixed_versions', []), 'unverified primary fix')
        if f.get('fixed_versions'):
            require(bool(f.get('fix_evidence')), 'missing fixed version provenance')
    return {'source_findings':source,'processed_findings':processed,
            'collapsed_duplicates':source-processed,
            'reported_fixes':have_fix,
            'unknown_severity':severities.get('UNKNOWN',0),
            'unmatched_or_ambiguous':sum(f.get('match_status') != 'matched' for f in findings)}


class API:
    def __init__(self, base, token):
        self.base = ensure_loopback(base)
        self.token = token

    def call(self, method, path, body=None, token_override=None):
        headers = {}
        auth = self.token if token_override is None else token_override
        if auth:
            headers['Authorization'] = 'Bearer ' + auth
        if body is not None:
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
            data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = json.load(resp)
                return resp.status, data
        except urllib.error.HTTPError as exc:
            # Only return status, not server bodies that could contain secrets.
            return exc.code, None
        except (OSError, ValueError) as exc:
            raise AcceptanceError('local API unavailable or invalid JSON') from exc


def fetch_all_dependency_findings(api, scan_id):
    total = None
    items = []
    while total is None or len(items) < total:
        path = f'/api/v1/scans/{scan_id}/findings?scanner_type=dependency&limit=100&offset={len(items)}'
        code, page = api.call('GET', path)
        require(code == 200 and isinstance(page, dict), 'failed to fetch dependency findings')
        if total is None:
            total = page.get('total')
            require(isinstance(total, int) and 0 <= total <= 10000, 'invalid dependency finding count')
        new = page.get('findings', [])
        require(isinstance(new, list) and (new or len(items) == total), 'findings pagination stalled')
        items.extend(new)
        require(len(items) <= total, 'finding pagination exceeded total')
    return items, total


def check_persisted_findings(analysis, persisted):
    # Compare multisets: aliases are normalized to primary_advisory_id by M2.4.
    enriched = Counter((f.get('package_name') or '', f.get('installed_version') or '', f.get('primary_advisory_id') or '') for f in analysis['findings'])
    db = Counter((f.get('package_name') or '', f.get('installed_version') or '', f.get('vulnerability_id') or '') for f in persisted)
    require(enriched == db, 'PostgreSQL findings do not match normalized analysis')


def save_evidence(filename, summary):
    target = Path(filename).expanduser()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if target.is_symlink():
        raise AcceptanceError('refusing to write evidence through symlink')
    # Truncate is permitted only for a regular existing file, never a symlink.
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(summary, handle, indent=2, sort_keys=True)
            handle.write('\n')
    finally:
        os.chmod(target, 0o600)


def acceptance(args):
    require(bool(args.project_id and args.token), 'set DEPSCOPE_DEMO_PROJECT_ID and DEPSCOPE_DEMO_API_TOKEN')
    api = API(args.url, args.token)
    code, _ = api.call('GET', '/api/v1/projects', token_override='')
    require(code == 401, 'API did not reject missing token')
    code, _ = api.call('GET', '/api/v1/projects', token_override='invalid-token')
    require(code == 401, 'API did not reject wrong token')
    code, ready = api.call('GET', '/ready')
    require(code == 200 and ready.get('status') == 'ready', 'database is not ready')
    code, created = api.call('POST', f'/api/v1/projects/{args.project_id}/scans', {})
    require(code == 202 and created and created.get('scan', {}).get('id'), 'could not create scan')
    scan_id = created['scan']['id']
    print('M2.5 scan:', scan_id, flush=True)
    code, queued = api.call('POST', f'/api/v1/scans/{scan_id}/execute-real')
    require(code == 202 and queued.get('execution_state') == 'queued_real', 'real scanner was not queued')
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        code, scan = api.call('GET', f'/api/v1/scans/{scan_id}')
        require(code == 200, 'scan status API failed')
        status = scan['scan']['status']
        if status in ('completed','partial','failed'):
            break
        time.sleep(3)
    else:
        raise AcceptanceError('scan execution timed out')
    code, tasks = api.call('GET', f'/api/v1/scans/{scan_id}/tasks')
    require(code == 200, 'tasks API failed')
    states = {task.get('scanner_type'):task.get('status') for task in tasks.get('tasks',[])}
    require(len(states) == len(tasks.get('tasks', [])) == 4, 'expected four distinct scanner tasks')
    require(states.get('dependency') == 'completed', 'dependency scanner did not complete')
    if args.require_all_scanners:
        require(status == 'completed' and all(x == 'completed' for x in states.values()), 'other scanners did not all complete')
    code, response = api.call('GET', f'/api/v1/scans/{scan_id}/dependency-analysis')
    require(code == 200 and response.get('scan_id') == scan_id, 'analysis API failed or wrong scan')
    analysis = response['analysis']
    metrics = validate_report(analysis)
    persisted,total = fetch_all_dependency_findings(api,scan_id)
    require(total == metrics['processed_findings'], 'DB processed count mismatch')
    check_persisted_findings(analysis,persisted)
    # A GET must not re-run the scanner or rewrite persisted findings.
    again,total_again = fetch_all_dependency_findings(api,scan_id)
    require(total_again == total and Counter(x.get('id') for x in again) == Counter(x.get('id') for x in persisted), 'findings not stable on read')
    report = {'status':'PASS','schema':'m2.5-acceptance-v1',
        'run_utc':datetime.now(timezone.utc).isoformat(),
        'scan_id':scan_id,'scan_status':status,'task_statuses':states,
        'unauthorized_requests_rejected':True,'database_ready':True,
        'findings_consistent_with_postgres':True, **metrics}
    save_evidence(args.evidence,report)
    print('Tasks:', ', '.join(k+'='+v for k,v in sorted(states.items())), flush=True)
    print('Raw:',metrics['source_findings'],'Processed:',metrics['processed_findings'],'Collapsed:',metrics['collapsed_duplicates'])
    print('Reported fixes:',metrics['reported_fixes'],'UNKNOWN severity:',metrics['unknown_severity'])
    print('PostgreSQL: verified, auth: 401/401, evidence:',args.evidence,flush=True)
    print('PASS: DEPSCOPE M2.5 dependency QA + secured API + PostgreSQL',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',default=os.getenv('DEPSCOPE_DEMO_URL','http://127.0.0.1:8085'))
    parser.add_argument('--project-id',default=os.getenv('DEPSCOPE_DEMO_PROJECT_ID',''))
    parser.add_argument('--token',default=os.getenv('DEPSCOPE_DEMO_API_TOKEN',''),help='prefer environment variable; avoids shell history')
    parser.add_argument('--timeout',type=int,default=360)
    parser.add_argument('--require-all-scanners',action='store_true',help='also require Syft, Gitleaks and Trivy completed')
    parser.add_argument('--evidence',default=os.getenv('DEPSCOPE_M2_5_EVIDENCE',str(Path.home()/'Downloads'/'depscope-m2-private'/'m2-5-acceptance.json')))
    args=parser.parse_args()
    try:
        require(1 <= args.timeout <= 1200, 'timeout must be between 1 and 1200s')
        acceptance(args)
    except (AcceptanceError, KeyError, TypeError, ValueError) as exc:
        sys.exit('FAIL: M2.5 acceptance: '+str(exc))


if __name__=='__main__':
    main()
