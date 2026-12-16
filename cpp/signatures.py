from pathlib import Path
import hashlib
from datetime import datetime,timezone,timedelta
from .canonical import canonical,fp,digest,ref
from .provider import OpenSSLProvider
def signed_payload(record):
 return {k:v for k,v in record.items() if k not in {"signature_hex"}}
def verify_source_attestation(record,source,fixture_root,provider=None,now=None,freshness_seconds=86400):
 e=[]
 if not isinstance(record,dict):return {"valid":False,"status":"BLOCK","errors":["SOURCE_ATTESTATION_INVALID"]}
 if record.get("source_id")!=source.get("source_id"):e.append("SOURCE_ID_MISMATCH")
 if record.get("source_fingerprint")!=source.get("source_fingerprint"):e.append("SOURCE_FINGERPRINT_MISMATCH")
 if record.get("source_reference")!=source.get("source_reference"):e.append("SOURCE_REFERENCE_MISMATCH")
 if record.get("authority_scope")!=source.get("authority_scope"):e.append("SOURCE_AUTHORITY_SCOPE_MISMATCH")
 if record.get("public_key_fingerprint")!=source.get("public_key_fingerprint"):e.append("SOURCE_SIGNING_KEY_FINGERPRINT_MISMATCH")
 if record.get("signature_algorithm")!=source.get("signature_algorithm"):e.append("SOURCE_SIGNATURE_ALGORITHM_MISMATCH")
 if not fp(record.get("source_fingerprint")):e.append("SOURCE_FINGERPRINT_INVALID")
 if not ref(record.get("nonce")):e.append("SOURCE_ATTESTATION_NONCE_INVALID")
 try:
  issued=record.get("issued_at");dt=datetime.fromisoformat(issued.replace("Z","+00:00"))
  if dt.tzinfo is None:raise ValueError()
  current=now or datetime.now(timezone.utc);age=current.astimezone(timezone.utc)-dt.astimezone(timezone.utc)
  if age<timedelta(0):e.append("SOURCE_ATTESTATION_FROM_FUTURE")
  if age>timedelta(seconds=freshness_seconds):e.append("SOURCE_ATTESTATION_STALE")
 except Exception:e.append("SOURCE_ATTESTATION_TIMESTAMP_INVALID")
 key_path=Path(fixture_root)/source.get("public_key_reference","").split(":",1)[-1]
 try:
  if hashlib.sha256(key_path.read_bytes()).hexdigest()!=source.get("public_key_fingerprint"):e.append("SOURCE_PUBLIC_KEY_FINGERPRINT_MISMATCH")
 except Exception:e.append("SOURCE_PUBLIC_KEY_UNAVAILABLE")
 try:sig=bytes.fromhex(record.get("signature_hex",""))
 except (ValueError,TypeError):sig=b"";e.append("SOURCE_SIGNATURE_ENCODING_INVALID")
 if e:return {"valid":False,"status":"BLOCK","errors":e}
 key=Path(fixture_root)/source["public_key_reference"].split(":",1)[1]
 p=provider or OpenSSLProvider(fixture_root=fixture_root)
 result=p.verify(source["signature_algorithm"],key_path,canonical(signed_payload(record)),sig)
 return {"valid":result.get("valid") is True,"status":result.get("status","BLOCK"),
  "errors":[] if result.get("valid") else ["SOURCE_SIGNATURE_INVALID"],"provider":result.get("provider","OpenSSL"),
  "attestation_digest":digest(signed_payload(record)),"production_assurance":False}
