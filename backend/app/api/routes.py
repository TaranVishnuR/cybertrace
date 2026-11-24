from fastapi import APIRouter, UploadFile, File, HTTPException
from pathlib import Path
import hashlib, uuid
router = APIRouter()
UPLOAD_DIR = Path("storage/originals")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED = {".png", ".jpg", ".jpeg", ".pdf", ".txt", ".eml", ".csv", ".json"}
@router.post("/evidence/upload")
async def upload_evidence(file: UploadFile = File(...)):
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED: raise HTTPException(415, "Unsupported file type")
    eid = str(uuid.uuid4()); dest = UPLOAD_DIR / f"{eid}{suffix}"; digest = hashlib.sha256()
    with dest.open("wb") as out:
        while chunk := await file.read(1024*1024):
            digest.update(chunk); out.write(chunk)
    return {"evidence_id":eid,"original_filename":file.filename,"stored_path":str(dest),"sha256":digest.hexdigest(),"note":"Preserve original; analyze a working copy."}
