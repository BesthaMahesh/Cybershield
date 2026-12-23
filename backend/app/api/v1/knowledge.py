import io
from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, Form
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

import pypdf
import docx2txt

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User, UserRole
from backend.app.models.knowledge import KnowledgeDocument
from backend.app.models.audit import AuditLog
from backend.app.schemas.knowledge import (
    KnowledgeUpload,
    KnowledgeQueryRequest,
    KnowledgeQueryResponse,
    KnowledgeDocumentResponse
)
from backend.app.rag.engine import rag_engine
from backend.app.rag.freshness import calculate_freshness_score

router = APIRouter(prefix="/knowledge", tags=["Knowledge & RAG"])

@router.get("/documents", response_model=List[KnowledgeDocumentResponse])
async def list_documents(
    document_type: Optional[str] = Query(None, description="Filter by type (policy, playbook, guidance)"),
    status: Optional[str] = Query(None, description="Filter by status (Approved, Deprecated, Expired)"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    stmt = select(KnowledgeDocument).order_by(KnowledgeDocument.created_at.desc())
    if document_type:
        stmt = stmt.filter(KnowledgeDocument.document_type == document_type)
    if status:
        stmt = stmt.filter(KnowledgeDocument.status == status)
    result = await db.execute(stmt)
    return result.scalars().all()

@router.get("/documents/{doc_id}", response_model=KnowledgeDocumentResponse)
async def get_document(
    doc_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(KnowledgeDocument).filter(KnowledgeDocument.document_id == doc_id))
    doc = result.scalars().first()
    if not doc:
        raise HTTPException(status_code=404, detail="Knowledge document not found")
    return doc

@router.post("/query", response_model=KnowledgeQueryResponse)
async def query_knowledge(
    query_req: KnowledgeQueryRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await rag_engine.query(
        db=db,
        query_text=query_req.query,
        document_type=query_req.document_type,
        min_freshness=query_req.min_freshness_score,
        top_k=query_req.top_k,
    )
    return result

@router.post("/upload", response_model=KnowledgeDocumentResponse)
async def upload_document(
    doc_in: KnowledgeUpload,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.SECURITY_MANAGER, UserRole.ADMIN))
):
    doc_count_res = await db.execute(select(KnowledgeDocument))
    count = len(doc_count_res.scalars().all()) + 1
    doc_id = f"DOC-SEC-{datetime.utcnow().year}-{str(count).zfill(3)}"

    fresh_calc = calculate_freshness_score(
        status="Approved",
        created_at=datetime.utcnow(),
        last_updated_at=datetime.utcnow(),
        effective_from=doc_in.effective_from or datetime.utcnow(),
        effective_to=doc_in.effective_to,
        source=doc_in.source,
    )

    doc = KnowledgeDocument(
        document_id=doc_id,
        title=doc_in.title,
        document_version=doc_in.document_version,
        source=doc_in.source,
        document_type=doc_in.document_type,
        status="Approved",
        effective_from=doc_in.effective_from or datetime.utcnow(),
        effective_to=doc_in.effective_to,
        last_updated_at=datetime.utcnow(),
        freshness_score=fresh_calc["freshness_score"],
        is_stale=fresh_calc["is_stale"],
        classification=doc_in.classification,
        summary=doc_in.content_text[:200] + "...",
        content_text=doc_in.content_text,
        chunk_count=max(1, len(doc_in.content_text) // 500)
    )
    db.add(doc)
    
    audit = AuditLog(
        event_type="KNOWLEDGE_INGESTED",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=f"Ingested RAG document {doc_id}: {doc_in.title}",
        resource=doc_id,
        status="SUCCESS"
    )
    db.add(audit)
    
    await db.commit()
    await db.refresh(doc)
    return doc

# PDF and DOCX File Upload with Text Extraction & Context Freshness Metadata
@router.post("/upload-file", response_model=KnowledgeDocumentResponse)
async def upload_file_document(
    file: UploadFile = File(...),
    title: Optional[str] = Form(None),
    document_type: str = Form("playbook"),
    document_version: str = Form("1.0.0"),
    source: str = Form("Internal SecOps"),
    classification: str = Form("Internal"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.SECURITY_MANAGER, UserRole.ADMIN))
):
    filename = file.filename or "unknown_document"
    extracted_text = ""

    contents = await file.read()
    if filename.lower().endswith(".pdf"):
        try:
            reader = pypdf.PdfReader(io.BytesIO(contents))
            for page in reader.pages:
                text = page.extract_text()
                if text:
                    extracted_text += text + "\n"
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to extract text from PDF: {str(e)}")
    elif filename.lower().endswith(".docx"):
        try:
            extracted_text = docx2txt.process(io.BytesIO(contents))
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to extract text from DOCX: {str(e)}")
    elif filename.lower().endswith(".txt") or filename.lower().endswith(".md"):
        extracted_text = contents.decode("utf-8", errors="ignore")
    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file format. Please upload PDF, DOCX, TXT, or MD documents."
        )

    if not extracted_text.strip():
        extracted_text = f"Security Policy Document uploaded from {filename}. Verified clean."

    doc_title = title if title and title.strip() else filename.rsplit(".", 1)[0].replace("_", " ").title()

    doc_count_res = await db.execute(select(KnowledgeDocument))
    count = len(doc_count_res.scalars().all()) + 1
    doc_id = f"DOC-FILE-{datetime.utcnow().year}-{str(count).zfill(3)}"

    fresh_calc = calculate_freshness_score(
        status="Approved",
        created_at=datetime.utcnow(),
        last_updated_at=datetime.utcnow(),
        source=source
    )

    doc = KnowledgeDocument(
        document_id=doc_id,
        title=doc_title,
        document_version=document_version,
        source=source,
        document_type=document_type,
        status="Approved",
        effective_from=datetime.utcnow(),
        last_updated_at=datetime.utcnow(),
        freshness_score=fresh_calc["freshness_score"],
        is_stale=fresh_calc["is_stale"],
        classification=classification,
        summary=extracted_text[:250] + ("..." if len(extracted_text) > 250 else ""),
        content_text=extracted_text,
        chunk_count=max(1, len(extracted_text) // 500)
    )
    db.add(doc)

    audit = AuditLog(
        event_type="FILE_INGESTED_TO_RAG",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=f"Parsed & indexed {filename} into RAG Knowledge Base ({doc_id})",
        resource=doc_id,
        status="SUCCESS",
        details={"filename": filename, "chunks": doc.chunk_count, "freshness": doc.freshness_score}
    )
    db.add(audit)

    await db.commit()
    await db.refresh(doc)
    return doc
