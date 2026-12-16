import copy,hashlib,importlib.util,json,sys,unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from cpp.simulation import scenario,run
from cpp.protocol import ConfirmationEngine,bind_repo39_authenticity
from cpp.registry import validate as validate_registry,independent
from cpp.provider import OpenSSLProvider
from cpp.live import evaluate
from cpp.canonical import digest
ROOT=Path(__file__).resolve().parents[1]
FIX=ROOT/"fixtures/synthetic"
NOW=datetime(2026,12,16,10,0,tzinfo=timezone.utc)
class CrossChannelTests(unittest.TestCase):
 def setUp(self):
  self.engine,self.source,self.att,self.receipts,self.scope=scenario(FIX,NOW)
 def confirm(self,engine=None,source=None,att=None,receipts="DEFAULT",scope=None):
  chosen=self.receipts if receipts=="DEFAULT" else receipts
  return (engine or self.engine).confirm((source or self.source)["source_id"],att or copy.deepcopy(self.att),
   copy.deepcopy(chosen),scope or self.scope)
 def test_synthetic_ed25519_two_channel_confirmation_pass(self):
  x=self.confirm();self.assertTrue(x["valid"]);self.assertEqual(len(x["confirmation"]["channel_ids"]),2)
  self.assertEqual(x["status"],"PASS_SYNTHETIC_CROSS_CHANNEL")
 def test_synthetic_ecdsa_two_channel_confirmation_pass(self):
  e,s,a,r,scope=scenario(FIX,NOW,"ECDSA-P256-SHA256")
  x=self.confirm(e,s,a,r,scope);self.assertTrue(x["valid"])
 def test_channel_fingerprint_mismatch_blocks(self):
  r=copy.deepcopy(self.receipts);r[1]["source_fingerprint"]="f"*64
  r[1]["receipt_digest"]=digest({k:v for k,v in r[1].items() if k!="receipt_digest"})
  x=self.confirm(receipts=r);self.assertIn("CROSS_CHANNEL_FINGERPRINT_MISMATCH",x["errors"])
 def test_same_operator_channels_block(self):
  self.engine.registry["channels"][1]["operator_ref"]=self.engine.registry["channels"][0]["operator_ref"]
  x=self.confirm();self.assertIn("CHANNEL_OPERATOR_COLLISION",x["errors"])
 def test_same_infrastructure_channels_block(self):
  self.engine.registry["channels"][1]["infrastructure_domain"]=self.engine.registry["channels"][0]["infrastructure_domain"]
  x=self.confirm();self.assertIn("CHANNEL_INFRASTRUCTURE_COLLISION",x["errors"])
 def test_same_control_domain_channels_block(self):
  self.engine.registry["channels"][1]["control_domain"]=self.engine.registry["channels"][0]["control_domain"]
  x=self.confirm();self.assertIn("CHANNEL_CONTROL_DOMAIN_COLLISION",x["errors"])
 def test_forged_channel_retrieval_signature_blocked(self):
  r=copy.deepcopy(self.receipts);sig=r[1]["signature_hex"]
  r[1]["signature_hex"]=("00" if sig[:2]!="00" else "ff")+sig[2:]
  r[1]["receipt_digest"]=digest({k:v for k,v in r[1].items() if k!="receipt_digest"})
  x=self.confirm(receipts=r);self.assertIn("CHANNEL_RECEIPT_SIGNATURE_INVALID",x["errors"])
 def test_wrong_channel_signing_key_blocked(self):
  r=copy.deepcopy(self.receipts);r[1]["signing_key_fingerprint"]="f"*64
  r[1]["receipt_digest"]=digest({k:v for k,v in r[1].items() if k!="receipt_digest"})
  x=self.confirm(receipts=r);self.assertIn("CHANNEL_RECEIPT_SIGNING_KEY_MISMATCH",x["errors"])
 def test_replayed_retrieval_receipt_blocked(self):
  self.assertTrue(self.confirm()["valid"])
  x=self.confirm();self.assertIn("REPLAYED_RETRIEVAL_NONCE",x["errors"])
  self.assertIn("REPLAYED_RETRIEVAL_RECEIPT",x["errors"])
 def test_replayed_source_attestation_blocked(self):
  self.assertTrue(self.confirm()["valid"])
  receipts=copy.deepcopy(self.receipts)
  for i,r in enumerate(receipts):
   r["nonce"]=f"RECEIPT:new-{i}";r["receipt_reference"]=f"RETRIEVAL:new-{i}"
   r["receipt_digest"]=digest({k:v for k,v in r.items() if k!="receipt_digest"})
  x=self.confirm(receipts=receipts)
  self.assertIn("REPLAYED_SOURCE_ATTESTATION_NONCE",x["errors"])
 def test_forged_source_signature_blocked(self):
  a=copy.deepcopy(self.att);a["signature_hex"]=("00" if a["signature_hex"][:2]!="00" else "ff")+a["signature_hex"][2:]
  x=self.confirm(att=a);self.assertIn("SOURCE_SIGNATURE_INVALID",x["errors"])
 def test_wrong_source_id_signature_blocked(self):
  a=copy.deepcopy(self.att);a["source_id"]="SRC:other-source"
  x=self.confirm(att=a);self.assertIn("SOURCE_ID_MISMATCH",x["errors"])
 def test_wrong_source_reference_blocked(self):
  a=copy.deepcopy(self.att);a["source_reference"]="SYNTHETIC:other-source"
  x=self.confirm(att=a);self.assertIn("SOURCE_REFERENCE_MISMATCH",x["errors"])
 def test_wrong_source_fingerprint_blocked(self):
  a=copy.deepcopy(self.att);a["source_fingerprint"]="a"*64
  x=self.confirm(att=a);self.assertIn("SOURCE_FINGERPRINT_MISMATCH",x["errors"])
 def test_stale_retrieval_receipt_blocked(self):
  r=copy.deepcopy(self.receipts)
  for z in r:
   z["retrieved_at"]=(NOW-timedelta(hours=2)).isoformat()
   z["receipt_digest"]=digest({k:v for k,v in z.items() if k!="receipt_digest"})
  x=self.confirm(receipts=r);self.assertIn("RETRIEVAL_RECEIPT_STALE",x["errors"])
 def test_future_retrieval_receipt_blocked(self):
  r=copy.deepcopy(self.receipts)
  for z in r:
   z["retrieved_at"]=(NOW+timedelta(minutes=1)).isoformat()
   z["receipt_digest"]=digest({k:v for k,v in z.items() if k!="receipt_digest"})
  x=self.confirm(receipts=r);self.assertIn("RETRIEVAL_TIMESTAMP_IN_FUTURE",x["errors"])
 def test_stale_source_attestation_blocked(self):
  a=copy.deepcopy(self.att);a["issued_at"]=(NOW-timedelta(days=2)).isoformat()
  a["signature_hex"]=__import__("cpp.simulation",fromlist=["make_signature"]).make_signature(
   {k:v for k,v in a.items() if k!="signature_hex"},FIX/"ed25519-test-private.pem","Ed25519")
  x=self.confirm(att=a);self.assertIn("SOURCE_ATTESTATION_STALE",x["errors"])
 def test_quarantined_channel_blocks(self):
  self.assertTrue(self.engine.quarantine("CHANNEL:archive-b","REF:compromise-suspected","security-reviewer")["valid"])
  x=self.confirm();self.assertTrue(any("CHANNEL_QUARANTINED" in z for z in x["errors"]))
 def test_quarantine_unknown_channel_blocks(self):
  x=self.engine.quarantine("CHANNEL:unknown","REF:incident","security-reviewer")
  self.assertIn("CHANNEL_NOT_REGISTERED",x["errors"])
 def test_wrong_scope_blocks(self):
  x=self.confirm(scope=["REPO38:OTHER_SCOPE"])
  self.assertIn("SOURCE_AUTHORITY_SCOPE_INSUFFICIENT",x["errors"])
 def test_bad_receipt_digest_blocks(self):
  r=copy.deepcopy(self.receipts);r[0]["receipt_digest"]="0"*64
  x=self.confirm(receipts=r);self.assertIn("RETRIEVAL_RECEIPT_DIGEST_INVALID",x["errors"])
 def test_one_channel_quorum_blocks(self):
  x=self.confirm(receipts=self.receipts[:1]);self.assertIn("CROSS_CHANNEL_QUORUM_LT_TWO",x["errors"])
 def test_registry_requires_independence_proof_refs(self):
  reg=copy.deepcopy(self.engine.registry);del reg["channels"][0]["operator_identity_reference"]
  x=validate_registry(reg,int(NOW.timestamp()))
  self.assertIn("CHANNEL_INDEPENDENCE_PROOF_REFERENCE_MISSING:CHANNEL:archive-a:operator_identity_reference",x["errors"])
 def test_unverified_channel_independence_blocks(self):
  reg=copy.deepcopy(self.engine.registry);reg["channels"][0]["independence_verified"]=False
  x=validate_registry(reg,int(NOW.timestamp()))
  self.assertIn("CHANNEL_INDEPENDENCE_NOT_VERIFIED:CHANNEL:archive-a",x["errors"])
 def test_public_key_outside_synthetic_root_blocks(self):
  p=OpenSSLProvider(fixture_root=FIX)
  x=p.verify("Ed25519",ROOT/"cpp/provider.py",b"x",b"y")
  self.assertFalse(x["valid"]);self.assertEqual(x["status"],"BLOCK")
 def test_repo39_binding_requires_confirmation(self):
  class W:records={}
  x=bind_repo39_authenticity(W(),"R34-X","AUTH_CHECKER",{"valid":False},"REF:source")
  self.assertIn("CROSS_CHANNEL_CONFIRMATION_REQUIRED",x["errors"])
 def test_synthetic_simulation_decision_record_only(self):
  x=run(FIX,NOW)
  self.assertEqual(x["verdict"],"PASS");self.assertEqual(x["confirmations_synthetic"],1)
  self.assertEqual(x["live_effect"],"NONE");self.assertEqual(x["production"],"BLOCKED_L0")
 def test_live_evaluation_exact(self):
  x=evaluate();self.assertEqual(x["sources_registered"],0);self.assertEqual(x["channels_verified"],0)
  self.assertEqual(x["confirmations"],0);self.assertEqual(x["verdict"],"NO_GO")
  self.assertEqual(x["production"],"BLOCKED_L0")
 def test_fuzz_malformed_registries_fail_closed(self):
  for x in (None,True,0,"bad",{},{"schema":"bad"}):
   self.assertFalse(validate_registry(x,int(NOW.timestamp()))["valid"])
 def test_fuzz_malformed_receipts_fail_closed(self):
  for r in (None,True,0,"bad",[],[None,{}]):
   x=self.confirm(receipts=r)
   self.assertFalse(x["valid"])
 def test_repo39_authenticity_binding_integration(self):
  repo39=Path.home()/"work/CeremonyEvidenceAcquisitionAndIndependentVerificationProof/cpp"
  spec=importlib.util.spec_from_file_location("repo39pkg",repo39/"__init__.py",submodule_search_locations=[str(repo39)])
  pkg=importlib.util.module_from_spec(spec);sys.modules["repo39pkg"]=pkg;spec.loader.exec_module(pkg)
  from repo39pkg.workflow import Workflow
  from repo39pkg.ledger import enrich
  from repo39pkg.fixtures import submission
  ledger_file=Path.home()/"work/IndependentCeremonyReadinessAndEvidenceReconciliationProof/examples/repo34-missing-item-ledger.json"
  rows=enrich(json.loads(ledger_file.read_text())["items"])
  row=rows[0];w=Workflow(rows,now=NOW)
  sub=submission(row,NOW);self.assertTrue(w.submit(row["item_id"],sub)["valid"])
  src_ref=sub["provenance"]["source_reference"];src_fp=sub["provenance"]["source_fingerprint"]
  engine,source,att,receipts,scope=scenario(FIX,NOW,source_fingerprint=src_fp,source_reference=src_ref)
  confirmation=engine.confirm(source["source_id"],att,receipts,scope)
  self.assertTrue(confirmation["valid"])
  bound=bind_repo39_authenticity(w,row["item_id"],"REPO40_AUTH_CHECKER",confirmation,src_ref)
  self.assertTrue(bound["valid"]);self.assertEqual(bound["repo39_state"],"AUTHENTICITY_CHECKED")
  self.assertEqual(w.records[row["item_id"]]["repo40_cross_channel_confirmation"]["confirmation_digest"],
   confirmation["confirmation"]["confirmation_digest"])
  self.assertTrue(w.verify_audit()["valid"])
if __name__=="__main__":unittest.main(verbosity=2)
