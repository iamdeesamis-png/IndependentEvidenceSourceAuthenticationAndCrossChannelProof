from datetime import datetime,timezone,timedelta
from .canonical import ref,role,fp,digest,canonical
from .registry import validate as validate_registry,independent
from .signatures import verify_source_attestation
from .provider import OpenSSLProvider
import hashlib
from .privacy import errors as privacy_errors
class ConfirmationEngine:
 def __init__(self,registry,fixture_root,now=None,freshness_seconds=3600,provider=None):
  self.registry=registry;self.fixture_root=fixture_root
  self.now=now or datetime.now(timezone.utc);self.freshness=timedelta(seconds=freshness_seconds)
  self.provider=provider;self.seen_nonces=set();self.seen_receipts=set();self.quarantined=set();self.audit=[]
 def quarantine(self,channel_id,reason_code,actor):
  if channel_id not in {c.get("channel_id") for c in self.registry.get("channels",[])}:return {"valid":False,"errors":["CHANNEL_NOT_REGISTERED"]}
  if not role(actor) or not ref(reason_code):return {"valid":False,"errors":["QUARANTINE_AUTHORITY_OR_REASON_INVALID"]}
  self.quarantined.add(channel_id)
  self.audit.append({"event":"CHANNEL_QUARANTINED","channel_id":channel_id,"reason_code":reason_code,"actor":actor})
  return {"valid":True,"state":"QUARANTINED"}
 def confirm(self,source_id,attestation,receipts,required_scope):
  e=[]
  rv=validate_registry(self.registry,int(self.now.timestamp()))
  if not rv["valid"]:return {"valid":False,"status":"BLOCK","errors":["SOURCE_CHANNEL_REGISTRY_INVALID",*rv["errors"]]}
  sources={x["source_id"]:x for x in self.registry["sources"]};source=sources.get(source_id)
  if not source:return {"valid":False,"status":"BLOCK","errors":["SOURCE_NOT_REGISTERED"]}
  if not isinstance(required_scope,list) or not required_scope or not set(required_scope).issubset(set(source["authority_scope"])):e.append("SOURCE_AUTHORITY_SCOPE_INSUFFICIENT")
  if not isinstance(attestation,dict):e.append("SOURCE_ATTESTATION_MISSING")
  else:
   sig=verify_source_attestation(attestation,source,self.fixture_root,self.provider,self.now,self.freshness.total_seconds())
   if not sig["valid"]:e.extend(sig["errors"])
   elif attestation.get("nonce") in self.seen_nonces:e.append("REPLAYED_SOURCE_ATTESTATION_NONCE")
  if not isinstance(receipts,list) or len(receipts)<2:return {"valid":False,"status":"BLOCK","errors":list(dict.fromkeys(e+["CROSS_CHANNEL_QUORUM_LT_TWO"]))}
  channel_by={c["channel_id"]:c for c in self.registry["channels"]}
  selected=[];seen_channels=set();receipt_digests=[]
  for r in receipts:
   if not isinstance(r,dict):e.append("RETRIEVAL_RECEIPT_INVALID");continue
   cid=r.get("channel_id");ch=channel_by.get(cid)
   if not ch:e.append("RETRIEVAL_CHANNEL_NOT_REGISTERED");continue
   if cid in seen_channels:e.append("DUPLICATE_RETRIEVAL_CHANNEL")
   seen_channels.add(cid);selected.append(ch)
   if cid not in source["channel_bindings"]:e.append("CHANNEL_NOT_BOUND_TO_SOURCE:"+str(cid))
   if cid in self.quarantined or ch.get("status")!="ACTIVE":e.append("CHANNEL_QUARANTINED_OR_INACTIVE:"+str(cid))
   if r.get("source_id")!=source_id:e.append("RETRIEVAL_SOURCE_MISMATCH")
   if r.get("source_fingerprint")!=source["source_fingerprint"]:e.append("CROSS_CHANNEL_FINGERPRINT_MISMATCH")
   if not role(r.get("retriever_seat")):e.append("RETRIEVER_SEAT_INVALID")
   if r.get("retriever_seat")==ch.get("operator_ref"):e.append("RETRIEVER_IS_CHANNEL_OPERATOR")
   if not ref(r.get("receipt_reference")):e.append("RETRIEVAL_RECEIPT_REFERENCE_INVALID")
   nonce=r.get("nonce")
   if not ref(nonce):e.append("RETRIEVAL_NONCE_INVALID")
   elif nonce in self.seen_nonces:e.append("REPLAYED_RETRIEVAL_NONCE")
   if r.get("receipt_reference") in self.seen_receipts:e.append("REPLAYED_RETRIEVAL_RECEIPT")
   ts=r.get("retrieved_at")
   try:
    d=datetime.fromisoformat(ts.replace("Z","+00:00"))
    if d.tzinfo is None:raise ValueError()
    age=self.now.astimezone(timezone.utc)-d.astimezone(timezone.utc)
    if age<timedelta(0):e.append("RETRIEVAL_TIMESTAMP_IN_FUTURE")
    if age>self.freshness:e.append("RETRIEVAL_RECEIPT_STALE")
   except Exception:e.append("RETRIEVAL_TIMESTAMP_INVALID")
   payload={k:v for k,v in r.items() if k!="receipt_digest"}
   calculated=digest(payload)
   if r.get("receipt_digest")!=calculated:e.append("RETRIEVAL_RECEIPT_DIGEST_INVALID")
   else:receipt_digests.append(calculated)
   if r.get("authority_scope")!=required_scope:e.append("RETRIEVAL_SCOPE_MISMATCH")
   if r.get("signature_algorithm")!=ch.get("signature_algorithm"):e.append("CHANNEL_RECEIPT_SIGNATURE_ALGORITHM_MISMATCH")
   if r.get("signing_key_fingerprint")!=ch.get("public_key_fingerprint"):e.append("CHANNEL_RECEIPT_SIGNING_KEY_MISMATCH")
   key_path=self.fixture_root/ ch.get("public_key_reference","").split(":",1)[-1]
   try:
    if hashlib.sha256(key_path.read_bytes()).hexdigest()!=ch.get("public_key_fingerprint"):e.append("CHANNEL_PUBLIC_KEY_FINGERPRINT_MISMATCH")
   except Exception:e.append("CHANNEL_PUBLIC_KEY_UNAVAILABLE")
   try:channel_sig=bytes.fromhex(r.get("signature_hex",""))
   except (ValueError,TypeError):channel_sig=b"";e.append("CHANNEL_RECEIPT_SIGNATURE_ENCODING_INVALID")
   signed={k:v for k,v in r.items() if k not in {"signature_hex","receipt_digest"}}
   pvd=self.provider or OpenSSLProvider(fixture_root=self.fixture_root)
   verified=pvd.verify(ch.get("signature_algorithm"),key_path,canonical(signed),channel_sig)
   if not verified.get("valid"):e.append("CHANNEL_RECEIPT_SIGNATURE_INVALID")
  e.extend(independent(selected)["errors"])
  if len(receipt_digests)!=len(receipts):e.append("RETRIEVAL_RECEIPTS_NOT_ALL_VALID")
  if len(set(receipt_digests))!=len(receipt_digests):e.append("DUPLICATE_RETRIEVAL_RECEIPT")
  if e:return {"valid":False,"status":"BLOCK","errors":list(dict.fromkeys(e))}
  for r in receipts:
   self.seen_nonces.add(r["nonce"]);self.seen_receipts.add(r["receipt_reference"])
  self.seen_nonces.add(attestation["nonce"])
  confirmation={"schema":"CrossChannelConfirmation/1","source_id":source_id,
   "source_fingerprint":source["source_fingerprint"],"source_reference":source["source_reference"],"authority_scope":required_scope,
   "signature_algorithm":source["signature_algorithm"],"attestation_digest":sig["attestation_digest"],
   "channel_ids":sorted(seen_channels),"retrieval_receipt_digests":receipt_digests,
   "confirmed_at":self.now.isoformat(),"synthetic":attestation.get("synthetic") is True,
   "status":"PASS_SYNTHETIC_CROSS_CHANNEL" if attestation.get("synthetic") is True else "PASS_CROSS_CHANNEL"}
  confirmation["confirmation_digest"]=digest(confirmation)
  self.audit.append({"event":"CROSS_CHANNEL_CONFIRMED","confirmation_digest":confirmation["confirmation_digest"],
   "source_fingerprint":source["source_fingerprint"],"channels":sorted(seen_channels)})
  return {"valid":True,"status":confirmation["status"],"errors":[],"confirmation":confirmation}
def bind_repo39_authenticity(workflow,item_id,actor,confirmation,source_reference):
 if not isinstance(confirmation,dict) or confirmation.get("valid") is False:return {"valid":False,"errors":["CROSS_CHANNEL_CONFIRMATION_REQUIRED"]}
 c=confirmation.get("confirmation",confirmation)
 if c.get("status") not in {"PASS_SYNTHETIC_CROSS_CHANNEL","PASS_CROSS_CHANNEL"}:return {"valid":False,"errors":["CROSS_CHANNEL_CONFIRMATION_NOT_PASS"]}
 rec=workflow.records.get(item_id)
 if not rec:return {"valid":False,"errors":["REPO39_ITEM_NOT_SUBMITTED"]}
 if c.get("source_fingerprint")!=rec.get("provenance",{}).get("source_fingerprint"):return {"valid":False,"errors":["REPO39_SOURCE_FINGERPRINT_BINDING_MISMATCH"]}
 if c.get("source_reference")!=rec.get("provenance",{}).get("source_reference"):return {"valid":False,"errors":["REPO39_CONFIRMED_SOURCE_REFERENCE_MISMATCH"]}
 if source_reference!=rec.get("provenance",{}).get("source_reference"):return {"valid":False,"errors":["REPO39_SOURCE_REFERENCE_BINDING_MISMATCH"]}
 result=workflow.check_authenticity(item_id,actor,c["source_fingerprint"],source_reference)
 if not result.get("valid"):return result
 rec["repo40_cross_channel_confirmation"]={"confirmation_digest":c["confirmation_digest"],
  "source_fingerprint":c["source_fingerprint"],"channel_ids":c["channel_ids"],"status":c["status"]}
 workflow._event(item_id,{"transition":"REPO40_CROSS_CHANNEL_CONFIRMATION_BOUND",
  "confirmation_digest":c["confirmation_digest"],"channel_ids":c["channel_ids"]})
 return {"valid":True,"state":"AUTHENTICITY_CHECKED","confirmation_digest":c["confirmation_digest"],
  "repo39_state":workflow.records[item_id]["state"]}
