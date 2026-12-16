import hashlib,subprocess,tempfile
from pathlib import Path
from datetime import timedelta
from .canonical import canonical,digest
from .protocol import ConfirmationEngine
def make_signature(record,private_key,algorithm):
 with tempfile.TemporaryDirectory(prefix="repo40-sign-") as td:
  m=Path(td)/"message";s=Path(td)/"signature";m.write_bytes(canonical(record))
  if algorithm=="Ed25519":args=["pkeyutl","-sign","-inkey",str(private_key),"-rawin","-in",str(m),"-out",str(s)]
  else:args=["dgst","-sha256","-sign",str(private_key),"-out",str(s),str(m)]
  r=subprocess.run(["openssl",*args],capture_output=True,timeout=5,check=False)
  if r.returncode:raise RuntimeError("synthetic fixture signing unavailable")
  return s.read_bytes().hex()
def scenario(fixture_root,now,algorithm="Ed25519",source_fingerprint=None,source_reference="SYNTHETIC:source-record"):
 root=Path(fixture_root);stem="ed25519-test" if algorithm=="Ed25519" else "ecdsa-test"
 priv=root/(stem+"-private.pem");pub=root/(stem+"-public.pem")
 keyfp=hashlib.sha256(pub.read_bytes()).hexdigest()
 source_fp=source_fingerprint or digest({"synthetic_artifact":"REPO40_TEST_ONLY","evidence":"sample"})
 scope=["REPO38:EVIDENCE_AUTHENTICATION"]
 channels=[
  {"channel_id":"CHANNEL:archive-a","operator_ref":"operator-a","operator_identity_reference":"AUTH:operator-a","infrastructure_domain":"infra-a","infrastructure_attestation_reference":"AUTH:infra-a","control_domain":"control-a","control_domain_attestation_reference":"AUTH:control-a","independence_verified":True,"signature_algorithm":"Ed25519","public_key_fingerprint":hashlib.sha256((root/"ed25519-test-public.pem").read_bytes()).hexdigest(),"public_key_reference":"KEY:ed25519-test-public.pem","status":"ACTIVE","authority_scopes":scope},
  {"channel_id":"CHANNEL:archive-b","operator_ref":"operator-b","operator_identity_reference":"AUTH:operator-b","infrastructure_domain":"infra-b","infrastructure_attestation_reference":"AUTH:infra-b","control_domain":"control-b","control_domain_attestation_reference":"AUTH:control-b","independence_verified":True,"signature_algorithm":"ECDSA-P256-SHA256","public_key_fingerprint":hashlib.sha256((root/"ecdsa-test-public.pem").read_bytes()).hexdigest(),"public_key_reference":"KEY:ecdsa-test-public.pem","status":"ACTIVE","authority_scopes":scope}]
 source={"source_id":"SRC:synthetic-source","source_reference":source_reference,"source_fingerprint":source_fp,"authority_scope":scope,
  "signature_algorithm":algorithm,"public_key_fingerprint":keyfp,"public_key_reference":"KEY:"+stem+"-public.pem",
  "channel_bindings":["CHANNEL:archive-a","CHANNEL:archive-b"],"not_before":int((now-timedelta(minutes=1)).timestamp()),
  "not_after":int((now+timedelta(days=1)).timestamp())}
 registry={"schema":"SourceChannelRegistry/1","sources":[source],"channels":channels}
 att={"schema":"SourceAttestation/1","source_id":source["source_id"],"source_reference":source_reference,
  "source_fingerprint":source_fp,"authority_scope":scope,"public_key_fingerprint":keyfp,
  "signature_algorithm":algorithm,"issued_at":now.isoformat(),"nonce":"RECEIPT:source-nonce-1","synthetic":True}
 att["signature_hex"]=make_signature({k:v for k,v in att.items() if k!="signature_hex"},priv,algorithm)
 receipts=[]
 for i,ch in enumerate(channels):
  r={"schema":"ChannelRetrievalReceipt/1","source_id":source["source_id"],"channel_id":ch["channel_id"],
   "source_fingerprint":source_fp,"authority_scope":scope,"retrieved_at":now.isoformat(),
   "retriever_seat":f"retriever-{i+1}","nonce":f"RECEIPT:retrieval-nonce-{i+1}",
   "receipt_reference":f"RETRIEVAL:receipt-{i+1}"}
  stem="ed25519-test" if i==0 else "ecdsa-test"
  r["signature_algorithm"]=ch["signature_algorithm"]
  r["signing_key_fingerprint"]=ch["public_key_fingerprint"]
  r["signature_hex"]=make_signature(r,root/(stem+"-private.pem"),ch["signature_algorithm"])
  r["receipt_digest"]=digest(r);receipts.append(r)
 engine=ConfirmationEngine(registry,root,now=now)
 return engine,source,att,receipts,scope
def run(fixture_root,now):
 engine,source,att,receipts,scope=scenario(fixture_root,now)
 result=engine.confirm(source["source_id"],att,receipts,scope)
 return {"decision":"SYNTHETIC_CROSS_CHANNEL_CONFIRMATION","synthetic":True,
  "verdict":"PASS" if result["valid"] else "BLOCK","sources_registered_synthetic":1,
  "channels_verified_synthetic":2,"confirmations_synthetic":1 if result["valid"] else 0,
  "source_signature":result.get("status"),"channel_independence":"PASS" if result["valid"] else "BLOCK",
  "matching_fingerprint":True,"confirmation":result.get("confirmation"),
  "errors":result.get("errors",[]),"live_effect":"NONE","ceremony_effect":"NONE",
  "production":"BLOCKED_L0"}
