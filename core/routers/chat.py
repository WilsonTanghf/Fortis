import os
import tempfile
from pathlib import Path
from typing import List, Dict, Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel


from .. import rag, store
from .. import report_intent as ri
from ..config import settings
from ..condense import condense_query
from ..kev_lookup import enrich_message_with_kev
from ..rag import ROLE_PRESETS
from ..structured import FORMAT_INSTRUCTIONS, REPAIR_INSTRUCTIONS, detect_structured_output_request, reply_has_valid_diagram, is_valid_gfm_table
from .report import generate_report_result
from engine import chat, chat_stream

router = APIRouter(prefix="/chat", tags=["chat"])

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
ALLOWED_IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".webp"}

class ChatRequest(BaseModel):
    engagement_id: str
    message: str
    history: Optional[List[Dict[str, str]]] = None
    role: Optional[str] = None


def _require_engagement(engagement_id: str) -> None:
    if not store.get_engagement(engagement_id):
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found. Create or select one first.")


async def _persist_turn(engagement_id: str, user_text: str, assistant_text: str) -> None:
    """Best-effort persistence of a chat turn; a failed write must never break
    the chat reply itself."""
    try:
        store.append_chat_message(engagement_id, "user", user_text)
        store.append_chat_message(engagement_id, "assistant", assistant_text)
    except Exception:
        pass

async def run_structured_turn(engagement_id: str, message: str, history, intent: str, role: Optional[str] = None) -> str:
    if role is not None and role not in ROLE_PRESETS:
        role = None
    messages = rag.build_chat_messages(engagement_id, message, history, role=role)
    messages[-1]["content"] += "\n\n" + FORMAT_INSTRUCTIONS[intent]
    reply = await chat(messages)
    
    valid = reply_has_valid_diagram(reply) if intent == "diagram" else is_valid_gfm_table(reply)
    if not valid:
        repair_history = history[-12:] + [{"role": "assistant", "content": reply}]
        messages = rag.build_chat_messages(engagement_id, REPAIR_INSTRUCTIONS[intent], repair_history, role=role)
        messages[-1]["content"] += "\n\nOriginal request: " + message
        reply = await chat(messages)
    
    return reply


@router.post("")
async def chat_endpoint(req: ChatRequest):
    _require_engagement(req.engagement_id)
    req.message = store.clean(req.message)
    if req.history:
        for entry in req.history:
            entry["content"] = store.clean(entry.get("content", ""))
    fmt = ri.detect_report_request(req.message)
    if fmt:
        if ri.is_stub_backend():
            reply = ri.chat_stub_gate_reply()
            await _persist_turn(req.engagement_id, req.message, reply)
            return {"reply": reply}
        result = await generate_report_result(req.engagement_id, fmt, req.message)
        if "error" in result:
            raise HTTPException(result.get("status", 400), result["error"])
        reply = ri.format_report_reply(result, ri.is_stub_backend())
        await _persist_turn(req.engagement_id, req.message, reply)
        return {"reply": reply}
    role = req.role if req.role in ROLE_PRESETS else None
    retrieval_query = await condense_query(req.history, req.message, settings.rag_level)
    intent = detect_structured_output_request(req.message)
    if intent:
        reply = await run_structured_turn(req.engagement_id, req.message, req.history or [], intent, role)
        await _persist_turn(req.engagement_id, req.message, reply)
        return {"reply": reply}
    enriched_message = enrich_message_with_kev(req.message)
    messages = rag.build_chat_messages(req.engagement_id, enriched_message, req.history, role=role, retrieval_query=retrieval_query)
    reply = await chat(messages)
    await _persist_turn(req.engagement_id, req.message, reply)
    return {"reply": reply}


@router.post("/stream")
async def chat_stream_endpoint(req: ChatRequest):
    _require_engagement(req.engagement_id)
    req.message = store.clean(req.message)
    if req.history:
        for entry in req.history:
            entry["content"] = store.clean(entry.get("content", ""))
    fmt = ri.detect_report_request(req.message)
    if fmt:
        if ri.is_stub_backend():
            async def gate_generator():
                reply = ri.chat_stub_gate_reply()
                await _persist_turn(req.engagement_id, req.message, reply)
                yield reply
            return StreamingResponse(gate_generator(), media_type="text/plain")
        result = await generate_report_result(req.engagement_id, fmt, req.message)
        if "error" in result:
            raise HTTPException(result.get("status", 400), result["error"])
        reply = ri.format_report_reply(result, ri.is_stub_backend())
        await _persist_turn(req.engagement_id, req.message, reply)
        async def generator():
            yield reply
        return StreamingResponse(generator(), media_type="text/plain")
    role = req.role if req.role in ROLE_PRESETS else None
    retrieval_query = await condense_query(req.history, req.message, settings.rag_level)
    intent = detect_structured_output_request(req.message)
    if intent:
        reply = await run_structured_turn(req.engagement_id, req.message, req.history or [], intent, role)
        await _persist_turn(req.engagement_id, req.message, reply)
        async def generator():
            yield reply
        return StreamingResponse(generator(), media_type="text/plain")
    enriched_message = enrich_message_with_kev(req.message)
    messages = rag.build_chat_messages(req.engagement_id, enriched_message, req.history, role=role, retrieval_query=retrieval_query)


    async def generator():
        acc = []
        async for token in chat_stream(messages):
            acc.append(token)
            yield token
        await _persist_turn(req.engagement_id, req.message, "".join(acc))


    return StreamingResponse(generator(), media_type="text/plain")


async def _save_upload(upload) -> str:
    """Stream an upload to a temp file, enforcing type and size limits."""
    suffix = Path(upload.filename or "").suffix.lower()
    if suffix not in ALLOWED_IMAGE_SUFFIXES:
        raise HTTPException(415, "Unsupported image type. Use PNG, JPEG, BMP or WebP.")
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="fortis_ocr_")
    size = 0
    try:
        with os.fdopen(fd, "wb") as handle:
            while True:
                chunk = await upload.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "Image exceeds 20 MiB.")
                handle.write(chunk)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


@router.post("/image")
async def chat_image_endpoint(
    engagement_id: str = Form(...),
    message: str = Form(""),
    role: Optional[str] = Form(None),
    file: UploadFile = File(...),
):
    _require_engagement(engagement_id)
    message = store.clean(message).strip() or "Analyse the indicators in this screenshot."
    role = role if role in ROLE_PRESETS else None

    try:
        from ..ocr_kev_pipeline import build_evidence
    except ImportError:
        raise HTTPException(503, "OCR dependencies are not installed.")

    path = await _save_upload(file)
    try:
        evidence = await run_in_threadpool(build_evidence, path)
    except ImportError:
        raise HTTPException(503, "OCR dependencies are not installed.")
    except ValueError:
        raise HTTPException(400, "Image could not be processed (unreadable or too large).")
    except Exception:
        raise HTTPException(500, "OCR failed.")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    cves = evidence["iocs"].get("cves", [])
    retrieval_query = " ".join([message] + cves)
    full_message = f"{message}\n\n{evidence['evidence_text']}"
    messages = rag.build_chat_messages(
        engagement_id, full_message, None, role=role, retrieval_query=retrieval_query
    )
    reply = await chat(messages)

    name = store.clean(Path(file.filename or "screenshot").name)[:80]
    await _persist_turn(engagement_id, f"[Screenshot: {name}] {message}", reply)
    return {
        "reply": reply,
        "ocr": {
            "iocs": evidence["iocs"],
            "kev_hits": evidence["kev_hits"],
            "kev_misses": evidence["kev_misses"],
            "kev_errors": evidence["kev_errors"],
            "skipped_cves": evidence["skipped_cves"],
        },
    }



@router.get("/history/{engagement_id}")
async def chat_history(engagement_id: str, limit: int = 500):
    _require_engagement(engagement_id)
    try:
        turns = store.get_chat_history(engagement_id, limit=limit)
    except (KeyError, ValueError):
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found.")
    return {"engagement_id": store.clean(engagement_id), "turns": turns}


@router.delete("/history/{engagement_id}")
async def chat_history_clear(engagement_id: str, confirm: bool = False):
    _require_engagement(engagement_id)
    if not confirm:
        raise HTTPException(400, "Pass confirm=true to delete chat history for this engagement.")
    removed = store.clear_chat_history(engagement_id)
    return {"engagement_id": store.clean(engagement_id), "removed": removed}