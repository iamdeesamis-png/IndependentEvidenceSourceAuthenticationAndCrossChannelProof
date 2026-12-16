from .canonical import fp,ref,role
from .privacy import errors as privacy_errors
def validate(registry,now):
 e=[]
 if not isinstance(registry,dict) or registry.get("schema")!="SourceChannelRegistry/1":return {"valid":False,"errors":["REGISTRY_SCHEMA_INVALID"]}
 e.extend(privacy_errors(registry))
 sources=registry.get("sources");channels=registry.get("channels")
 if not isinstance(sources,list) or not isinstance(channels,list):return {"valid":False,"errors":e+["REGISTRY_COLLECTION_INVALID"]}
 cids=set();byc={}
 for c in channels:
  if not isinstance(c,dict):e.append("CHANNEL_RECORD_INVALID");continue
  cid=c.get("channel_id")
  if not ref(cid):e.append("CHANNEL_ID_INVALID");continue
  if cid in cids:e.append("DUPLICATE_CHANNEL_ID")
  cids.add(cid);byc[cid]=c
  if not all(role(c.get(k)) for k in ("operator_ref","infrastructure_domain","control_domain")):e.append("CHANNEL_INDEPENDENCE_ATTRIBUTES_MISSING:"+cid)
  for k in ("operator_identity_reference","infrastructure_attestation_reference","control_domain_attestation_reference"):
   if not ref(c.get(k)):e.append("CHANNEL_INDEPENDENCE_PROOF_REFERENCE_MISSING:"+cid+":"+k)
  if c.get("independence_verified") is not True:e.append("CHANNEL_INDEPENDENCE_NOT_VERIFIED:"+cid)
  if c.get("signature_algorithm") not in {"Ed25519","ECDSA-P256-SHA256"}:e.append("CHANNEL_SIGNATURE_ALGORITHM_INVALID:"+cid)
  if not fp(c.get("public_key_fingerprint")):e.append("CHANNEL_PUBLIC_KEY_FINGERPRINT_INVALID:"+cid)
  if not ref(c.get("public_key_reference")):e.append("CHANNEL_PUBLIC_KEY_REFERENCE_INVALID:"+cid)
  if c.get("status") not in {"ACTIVE","QUARANTINED"}:e.append("CHANNEL_STATUS_INVALID:"+cid)
  if not isinstance(c.get("authority_scopes"),list) or not c["authority_scopes"]:e.append("CHANNEL_AUTHORITY_SCOPE_EMPTY:"+cid)
 sids=set()
 for s in sources:
  if not isinstance(s,dict):e.append("SOURCE_RECORD_INVALID");continue
  sid=s.get("source_id")
  if not ref(sid):e.append("SOURCE_ID_INVALID");continue
  if sid in sids:e.append("DUPLICATE_SOURCE_ID")
  sids.add(sid)
  if not fp(s.get("source_fingerprint")):e.append("SOURCE_FINGERPRINT_INVALID:"+sid)
  if not ref(s.get("source_reference")):e.append("SOURCE_REFERENCE_INVALID:"+sid)
  if not isinstance(s.get("authority_scope"),list) or not s["authority_scope"]:e.append("SOURCE_AUTHORITY_SCOPE_EMPTY:"+sid)
  if s.get("signature_algorithm") not in {"Ed25519","ECDSA-P256-SHA256"}:e.append("SOURCE_SIGNATURE_ALGORITHM_INVALID:"+sid)
  if not fp(s.get("public_key_fingerprint")):e.append("SOURCE_PUBLIC_KEY_FINGERPRINT_INVALID:"+sid)
  if not ref(s.get("public_key_reference")):e.append("SOURCE_PUBLIC_KEY_REFERENCE_INVALID:"+sid)
  if not isinstance(s.get("channel_bindings"),list) or len(s["channel_bindings"])<2:e.append("SOURCE_CHANNEL_BINDINGS_LT_TWO:"+sid)
  else:
   if len(set(s["channel_bindings"]))!=len(s["channel_bindings"]):e.append("DUPLICATE_SOURCE_CHANNEL_BINDING:"+sid)
   for cid in s["channel_bindings"]:
    c=byc.get(cid)
    if not c:e.append("SOURCE_CHANNEL_NOT_REGISTERED:"+sid);continue
    if not set(s["authority_scope"]).issubset(set(c.get("authority_scopes",[]))):e.append("CHANNEL_SCOPE_EXCEEDS_AUTHORITY:"+cid)
  if not isinstance(s.get("not_before"),int) or not isinstance(s.get("not_after"),int) or s.get("not_before",0)>now or s.get("not_after",0)<=now:e.append("SOURCE_AUTHORITY_TIME_INVALID:"+sid)
 return {"valid":not e,"errors":list(dict.fromkeys(e)),"source_count":len(sources),"channel_count":len(channels)}
def independent(channels):
 e=[]
 if len(channels)<2:return {"valid":False,"errors":["CROSS_CHANNEL_QUORUM_LT_TWO"]}
 for field,code in (("operator_ref","CHANNEL_OPERATOR_COLLISION"),("infrastructure_domain","CHANNEL_INFRASTRUCTURE_COLLISION"),("control_domain","CHANNEL_CONTROL_DOMAIN_COLLISION")):
  vals=[x.get(field) for x in channels]
  if any(not role(v) for v in vals):e.append("CHANNEL_INDEPENDENCE_ATTRIBUTE_INVALID:"+field)
  if len(vals)!=len(set(vals)):e.append(code)
 if any(c.get("status")!="ACTIVE" for c in channels):e.append("CHANNEL_QUARANTINED_OR_INACTIVE")
 return {"valid":not e,"errors":list(dict.fromkeys(e))}
