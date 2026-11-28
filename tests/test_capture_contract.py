from pathlib import Path
import json
from pcp.package_builder import build_pcp_package
from pcp.verifier import verify_package
from pcp.adapters.external import build_external_package
from pcp.patching import create_unified_patch_from_dirs
from pcp.hashing import sha256_file

POLICY=Path(__file__).resolve().parents[1]/'configs/policies/minimal.yaml'
def trees(tmp_path):
    base=tmp_path/'base';candidate=tmp_path/'candidate';base.mkdir();candidate.mkdir()
    (base/'value.txt').write_bytes(b'old\r\n');(candidate/'value.txt').write_bytes(b'new\r\n')
    return base,candidate

def test_recipe_environment_is_used_in_capture_and_replay(tmp_path):
    base,candidate=trees(tmp_path);pkg=tmp_path/'package'
    command={'command':'python -c "import os; assert os.environ[\'PCP_TEST_VALUE\']==\'bound-value\'"',
             'tool':'test','action':'test','env':{'PCP_TEST_VALUE':'bound-value'}}
    build_pcp_package(base_dir=base,candidate_dir=candidate,output_dir=pkg,policy_path=POLICY,
                      base_kind='unit-test',base_identifier='env',commands=[command],producer={'name':'test'})
    report=verify_package(pkg,policy_path=POLICY)
    assert report['accepted'] and report['replay']['runs'][0]['exit_code']==0

def test_external_patch_reconstruction_and_raw_digest_binding(tmp_path):
    base,candidate=trees(tmp_path);raw=tmp_path/'trajectory.json'
    raw.write_text('{"events":[]}\n');emitted=tmp_path/'emitted.diff'
    emitted.write_bytes(create_unified_patch_from_dirs(base,candidate)[0].encode())
    pkg=tmp_path/'package'
    build_external_package(base_dir=base,emitted_patch=emitted,raw_files=[raw],output_dir=pkg,
        commands=[{'command':'python -c "from pathlib import Path; assert Path(\'value.txt\').read_bytes()==b\'new\\r\\n\'"','tool':'test','action':'test'}],
        policy_path=POLICY,subject_id='external-byte-test',benchmark='focused-test',agent_name='fixture',capture_kind='compatibility')
    m=json.loads((pkg/'manifest.json').read_text());entries=[a for a in m['artifacts'] if a['type']=='external_raw']
    assert len(entries)==2 and {a['sha256'] for a in entries}=={sha256_file(raw),sha256_file(emitted)}
    assert verify_package(pkg,policy_path=POLICY)['accepted']
    target=pkg/next(a['path'] for a in entries if a['sha256']==sha256_file(raw));target.write_text('altered')
    report=verify_package(pkg,policy_path=POLICY)
    assert not report['accepted'] and not report['integrity']['ok'] and report['replay']['runs']==[]
