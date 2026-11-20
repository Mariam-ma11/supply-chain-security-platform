"""Offline tests for local M2.5 acceptance helpers. No network or credentials."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('m25', Path(__file__).with_name('m2_5_acceptance.py'))
m25 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m25)


def sample():
    f = {'id':'stable-one','source_finding_ids':['raw-a','raw-b'], 'primary_advisory_id':'CVE-2026-1', 'package_name':'example/lib', 'installed_version':'1.0',
         'severity':'HIGH','priority':'P2','fixed_versions':['1.2'],'fixed_version':'1.2','fix_evidence':'OSV fixed endpoint','match_status':'matched'}
    return {'schema_version':'m2.3-v1','source_schema_version':'m2.2-v1','scanner_status':'completed',
            'summary':{'source_findings':2,'processed_findings':1,'collapsed_duplicates':1,'severity_counts':{'HIGH':1},'priority_counts':{'P2':1},'with_reported_fix':1},
            'findings':[f]}

class TestM25(unittest.TestCase):
    def test_valid_report(self):
        self.assertEqual(m25.validate_report(sample())['processed_findings'],1)

    def test_inconsistent_counts_fail(self):
        r=sample();r['summary']['processed_findings']=5
        with self.assertRaises(m25.AcceptanceError):m25.validate_report(r)

    def test_missing_fix_provenance_fails(self):
        r=sample();r['findings'][0]['fix_evidence']=''
        with self.assertRaises(m25.AcceptanceError):m25.validate_report(r)

    def test_fake_fix_fails(self):
        r=sample();r['findings'][0]['fixed_version']='9.9'
        with self.assertRaises(m25.AcceptanceError):m25.validate_report(r)

    def test_cross_check_all_fields(self):
        r=sample()
        db=[{'package_name':'example/lib','installed_version':'1.0','vulnerability_id':'CVE-2026-1'}]
        m25.check_persisted_findings(r,db)
        db[0]['installed_version']='2.0'
        with self.assertRaises(m25.AcceptanceError):m25.check_persisted_findings(r,db)

    def test_rejects_remote_target(self):
        for origin in ('http://example.com:8085','https://127.0.0.1:8085','http://127.0.0.1:8085/other','http://admin:pwd@127.0.0.1:8085'):
            with self.assertRaises(m25.AcceptanceError):m25.ensure_loopback(origin)

    def test_unknown_severity_is_review_not_passed_safe(self):
        r=sample();r['findings'][0].update({'severity':'UNKNOWN','priority':'REVIEW','fixed_version':'','fixed_versions':[]})
        r['summary']['severity_counts']={'UNKNOWN':1}
        r['summary']['priority_counts']={'REVIEW':1}
        r['summary']['with_reported_fix']=0
        self.assertEqual(m25.validate_report(r)['unknown_severity'],1)

if __name__=='__main__':unittest.main()
