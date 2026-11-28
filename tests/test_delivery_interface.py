from pathlib import Path
import json, shutil, subprocess, sys

import pytest
from pcp import cli
from pcp.verifier import verify_package


def run_cli(*args, cwd=None):
    return subprocess.run([sys.executable, '-m', 'pcp', *map(str,args)],cwd=cwd,text=True,capture_output=True)


@pytest.fixture(scope='module')
def built_example(tmp_path_factory):
    root=tmp_path_factory.mktemp('pcp-interface')
    example=root/'example'
    result=run_cli('init-example',example)
    assert result.returncode==0,result.stderr
    assert (example/'base/toycalc/core.py').is_file()
    assert (example/'candidate/tests/test_core.py').is_file()
    package=root/'package'
    result=run_cli('build','--base-dir',example/'base','--candidate-dir',example/'candidate','--output-dir',package,
                   '--build-command','python -m compileall -q toycalc',
                   '--test-command','python -m pytest tests/test_core.py --junitxml=test_unit.xml',
                   '--report-path','test_unit.xml')
    assert result.returncode==0,result.stderr
    return root,package


def test_bundled_policies_available_outside_source(tmp_path):
    result=run_cli('policy-list',cwd=tmp_path)
    assert result.returncode==0,result.stderr
    assert {p['policy_id'] for p in json.loads(result.stdout)['policies']}=={'pcp-minimal','pcp-medium','pcp-strict','pcp-audit'}
    assert all(Path(p['path']).is_file() for p in json.loads(result.stdout)['policies'])


def test_default_policy_accepts_build_and_test_activity(built_example):
    root,package=built_example
    report_path=root/'consumer-report.json'
    result=run_cli('verify',package,'--json','--output',report_path)
    assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report['accepted'] is True
    assert len(report['replay']['runs'])==2
    assert json.loads(report_path.read_text())['accepted'] is True
    assert not (package/'consumer-report.json').exists()
    events=[json.loads(line) for line in (package/'trace/trace.jsonl').read_text().splitlines()]
    assert [event['tool'] for event in events]==['build','test']


def test_rejection_and_precheck_guard(built_example,tmp_path,monkeypatch):
    _,package=built_example
    altered=tmp_path/'altered';shutil.copytree(package,altered)
    (altered/'patch.diff').write_text((altered/'patch.diff').read_text()+'\n# altered\n')
    def replay_must_not_execute(*args,**kwargs):
        raise AssertionError('Replay was invoked after a failed integrity check')
    monkeypatch.setattr('pcp.verifier._replay_check',replay_must_not_execute)
    report=verify_package(altered)
    assert report['accepted'] is False and report['replay']['runs']==[]
    result=run_cli('verify',altered,'--json')
    assert result.returncode==2,result.stderr
    assert json.loads(result.stdout)['integrity']['ok'] is False


def test_malformed_input_has_execution_error_status(tmp_path):
    (tmp_path/'manifest.json').write_text('{}')
    result=run_cli('verify',tmp_path)
    assert result.returncode==3
    assert 'ValidationError' in result.stderr and 'Traceback' not in result.stderr


def test_unknown_disabled_check_rejected(tmp_path):
    result=run_cli('verify',tmp_path,'--disable-check','unknown')
    assert result.returncode==2 and 'invalid choice' in result.stderr


def test_example_refuses_nonempty_destination(tmp_path):
    existing=tmp_path/'existing';existing.mkdir();(existing/'preserve.txt').write_text('keep')
    result=run_cli('init-example',existing)
    assert result.returncode!=0
    assert (existing/'preserve.txt').read_text()=='keep'


def test_generic_command_does_not_create_missing_commands():
    args=cli.build_parser().parse_args(['build','--base-dir','a','--candidate-dir','b','--output-dir','out'])
    assert args.subcommand=='build' and args.command is None
    assert args.build_command is None and args.test_command is None
