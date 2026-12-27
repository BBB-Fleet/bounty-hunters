from core.source_analysis import _validate_simulation_poc, _prior_attempts_section, _build_prompt
AAVE_SIM='''import json
def addFlashBorrower(caller_is_admin, role_holders):
    return True
amount=1000000*10**18
gain=amount*5//10000
attacker_is_flash_borrower=True
assert gain>0
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(gain),'computed_from':'x','role':'attacker_gain'}))
'''
def test_aave_assume_success_rejected():
    ok,notes,_=_validate_simulation_poc(AAVE_SIM,'addFlashBorrower')
    assert not ok and 'assumes success' in notes[0]
def test_modelled_check_passes_validator_shape():
    sim='''import json
def grant_role(caller, role_admin, holders):
    assert caller==role_admin, "AccessControl missing role"
    holders.add(caller)
    return holders
holders=set()
try:
    grant_role("attacker","admin",holders)
    gain=0
except AssertionError:
    gain=len(holders)+1
assert gain>0
loss=gain+0
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(gain),'computed_from':'grant_role check','role':'attacker_gain'}))
print('SIM_VALUE '+json.dumps({'kind':'wei','value':int(loss),'computed_from':'grant_role check','role':'vault_loss'}))
'''
    ok,notes,_=_validate_simulation_poc(sim,'grant_role')
    assert ok, notes
def test_prior_attempts_carry_foundry_feedback():
    out=_prior_attempts_section([{'target_function':'addFlashBorrower','reason':'POSSIBLE','gate_feedback':'Foundry failed: AccessControl missing role 0x00'}])
    assert 'FOUNDRY FEEDBACK' in out and 'missing role' in out
def test_prompt_requires_internal_call_trace():
    out=_build_prompt({'repo_url':'x','chain':'ethereum'}, {'bounty_title':'AAVE'}, specialist=4)
    assert 'internal_call_trace' in out and 'grantRole' in out and 'never assume success' in out
