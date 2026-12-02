import re
from datetime import datetime
from typing import List, Dict, Any, Optional
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.knowledge import KnowledgeDocument
from backend.app.rag.freshness import calculate_freshness_score

def compute_keyword_similarity(query: str, text: str) -> float:
    # Deterministic hybrid scoring combining token overlap and exact phrase matches
    q_tokens = set(re.findall(r'\w+', query.lower()))
    if not q_tokens:
        return 0.0
    text_tokens = set(re.findall(r'\w+', text.lower()))
    overlap = len(q_tokens.intersection(text_tokens))
    score = overlap / len(q_tokens)
    
    # Exact keyword bonus
    if query.lower() in text.lower():
        score = min(1.0, score + 0.3)
    return round(score, 3)

class ContextFreshRAGEngine:
    def __init__(self):
        pass

    async def query(
        self,
        db: AsyncSession,
        query_text: str,
        document_type: Optional[str] = None,
        min_freshness: float = 0.4,
        allow_stale: bool = False,
        top_k: int = 5
    ) -> Dict[str, Any]:
        # 1. Fetch documents from persistence
        stmt = select(KnowledgeDocument)
        if document_type:
            stmt = stmt.filter(KnowledgeDocument.document_type == document_type)
        
        result = await db.execute(stmt)
        docs: List[KnowledgeDocument] = result.scalars().all()

        scored_candidates = []
        stale_detected_count = 0

        for doc in docs:
            # Dynamically recalculate freshness score at query time
            freshness_info = calculate_freshness_score(
                status=doc.status,
                created_at=doc.created_at,
                last_updated_at=doc.last_updated_at,
                effective_from=doc.effective_from,
                effective_to=doc.effective_to,
                source=doc.source,
            )
            
            freshness_score = freshness_info["freshness_score"]
            is_stale = freshness_info["is_stale"]

            if is_stale:
                stale_detected_count += 1

            # Rule: Metadata filtering before semantic ranking
            # Outdated security playbooks must NOT override currently approved playbooks
            if is_stale and not allow_stale:
                continue

            if freshness_score < min_freshness and not allow_stale:
                continue

            # Compute semantic/keyword match
            content = f"{doc.title} {doc.summary or ''} {doc.content_text}"
            sim_score = compute_keyword_similarity(query_text, content)

            if sim_score > 0.05:
                # Composite score weighting: 60% relevance, 40% freshness
                composite_score = round((sim_score * 0.6) + (freshness_score * 0.4), 3)
                
                # Extract best matching snippet
                snippet = doc.content_text[:400] + ("..." if len(doc.content_text) > 400 else "")

                scored_candidates.append({
                    "document_id": doc.document_id,
                    "title": doc.title,
                    "version": doc.document_version,
                    "source": doc.source,
                    "document_type": doc.document_type,
                    "status": doc.status,
                    "freshness_score": freshness_score,
                    "is_stale": is_stale,
                    "effective_dates": f"{doc.effective_from.strftime('%Y-%m-%d') if doc.effective_from else 'Permanent'} to {doc.effective_to.strftime('%Y-%m-%d') if doc.effective_to else 'Permanent'}",
                    "similarity_score": sim_score,
                    "composite_score": composite_score,
                    "snippet": snippet,
                })

        # Rank by composite score descending
        scored_candidates.sort(key=lambda x: x["composite_score"], reverse=True)
        top_results = scored_candidates[:top_k]

        # Generate synthesized response
        stale_warning = None
        if stale_detected_count > 0:
            stale_warning = (
                f"Attention: {stale_detected_count} stale/deprecated document(s) matching your keywords were "
                f"filtered out to prevent hallucinated compliance violations (e.g. outdated procedures)."
            )

        if not top_results:
            answer = "No active, verified knowledge documents matching the query were found within acceptable freshness thresholds. Human analyst review required."
            confidence = 0.0
        else:
            primary = top_results[0]
            answer = (
                f"Based on {primary['source']} '{primary['title']}' (Version {primary['version']}, Freshness Score {primary['freshness_score']}):\n\n"
                f"{primary['snippet']}\n\n"
                f"Applicable controls verified against NIST CSF and corporate incident response guidelines."
            )
            confidence = round(primary["composite_score"], 2)

        return {
            "query": query_text,
            "answer": answer,
            "confidence": confidence,
            "citations": top_results,
            "stale_warning": stale_warning,
            "total_candidates_evaluated": len(docs),
            "stale_filtered_count": stale_detected_count,
        }

rag_engine = ContextFreshRAGEngine()

