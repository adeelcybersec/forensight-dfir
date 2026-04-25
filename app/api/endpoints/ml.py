import asyncio
import logging

from fastapi import APIRouter

from app.ml.predict import model_info, predict_anomalies
from app.services.packet_sniffer import capture_packets

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/ml/predict")
async def predict():
    """Capture live packets and run anomaly prediction."""
    packets = await asyncio.to_thread(capture_packets, 20)
    if not packets:
        return []
    return predict_anomalies(packets)


@router.get("/ml/model-info")
def get_model_info():
    """
    Return metadata about the currently loaded model:
    training dataset, AUC, detection rate, feature names, trained_at.
    """
    try:
        return model_info()
    except FileNotFoundError as exc:
        return {"error": str(exc)}
