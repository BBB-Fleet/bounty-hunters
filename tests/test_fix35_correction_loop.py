"""Fix35: correction loop (Blade Dec 27)."""
import os, tempfile
from core.correction_loop import wording_fields, correction_notes, RETURNED_FOR_CORRECTION
from core.fleet2_outcome import classify_fleet2_outcome, pass_outcome
from core.foundry_runner import prepare_repo, prepare_verified_source

def test_possible_wording_never_denied():
    w = wording_fields("POSSIBLE")
    assert w["finding_status"] == "POSSIBLE"
    assert w["evidence_validation"] == "FAILED"
    assert w["approval"] == "NOT_GRANTED"
    assert w["fleet1_review_category"] == RETURNED_FOR_CORRECTION

def test_classify_possible_not_denied_evidence():
    out = classify_fleet2_outcome(
        reason="foundry gate not verified",
        category={"denial_category": "DENIED_EVIDENCE"},
        analysis={"grounded": True, "simulation_poc": "x"},
        trial_results=[{"passed": True}])
    assert out["fleet2_outcome"] == "POSSIBLE"
    assert out["denial_category"] != "DENIED_EVIDENCE"
    assert out["finding_status"] == "POSSIBLE"

def test_pass_wording():
    out = pass_outcome()
    assert out["evidence_validation"] == "PASSED"
    assert out["approval"] == "PENDING_FLEET1_REVIEW"

def test_no_clone_empty_url():
    proj, note = prepare_repo("", "", tempfile.mkdtemp())
    assert proj is None and "no clone attempted" in note

def test_verified_source_build_tree():
    work = tempfile.mkdtemp()
    proj, note = prepare_verified_source(
        [{"path": "verified/1/0xabc/contracts/EndpointV2.sol",
          "content": "contract EndpointV2 { function send() public {} }"},
         {"path": "../evil.sol", "content": "contract E {}"}], work)
    assert proj and os.path.isfile(os.path.join(
        proj, "verified/1/0xabc/contracts/EndpointV2.sol"))
    assert not os.path.exists(os.path.join(work, "evil.sol"))
    assert os.path.isfile(os.path.join(proj, "foundry.toml"))

def test_verified_source_unavailable_honest():
    proj, note = prepare_verified_source([], tempfile.mkdtemp())
    assert proj is None and "gate unverified" in note

def test_correction_notes_exact_items():
    n = correction_notes(["Foundry unverified", "consensus hash missing"])
    assert "Foundry unverified" in n and "not a denial" in n
