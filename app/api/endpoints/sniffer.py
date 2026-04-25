import asyncio
from fastapi import APIRouter, Query

from app.services.packet_sniffer import capture_packets

router = APIRouter()


@router.get("/sniff")
async def sniff_packets(limit: int = Query(20, le=100)):
    """
    Capture live packets. Runs in thread pool so it doesn't block FastAPI.
    FIX: original called blocking pyshark directly in the endpoint coroutine.
    """
    packets = await asyncio.to_thread(capture_packets, limit)
    return {"count": len(packets), "packets": packets}
