from pathlib import Path
import pytest
from pcp.patching import create_unified_patch_from_dirs, apply_patch
from pcp.adapters.defects4j_test import test_status as status_oracle

@pytest.mark.parametrize("old,new", [(b"one\r\ntwo\r\n",b"one\r\nthree\r\n"),(b"one\ntwo",b"one\nthree"),(b"one\ntwo\n",b"one\ntwo"),(None,b"new\n"),(b"old\n",None)])
def test_patch_preserves_bytes(tmp_path, old, new):
    base=tmp_path/'base';cand=tmp_path/'cand';base.mkdir();cand.mkdir()
    if old is not None:(base/'x.txt').write_bytes(old)
    if new is not None:(cand/'x.txt').write_bytes(new)
    text, names=create_unified_patch_from_dirs(base,cand)
    patch=tmp_path/'change.diff';patch.write_bytes(text.encode())
    apply_patch(base,patch)
    assert names==['x.txt']
    if new is None:assert not (base/'x.txt').exists()
    else:assert (base/'x.txt').read_bytes()==new

@pytest.mark.parametrize("rc,out,status",[(0,'Failing tests: 0\n',0),(0,'Failing tests: 1\n',1),(0,'not a checkout',3),(1,'Failing tests: 0',1),(0,'Failing tests: 0\nFailing tests: 0',3)])
def test_test_status(rc,out,status):
    assert status_oracle(rc,out)==status
