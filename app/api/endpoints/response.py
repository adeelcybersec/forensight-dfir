from fastapi import APIRouter

from app.services.firewall import block_ip
from app.services.blocklist import add_ip, load_blocked

router = APIRouter()


@router.post("/response/block/{ip}")
def manual_block(ip: str):
    """Manually block an IP via blocklist + OS firewall."""
    added = add_ip(ip)
    fw = block_ip(ip)
    return {"ip": ip, "added_to_blocklist": added, "firewall": fw}


@router.get("/response/blocklist")
def get_blocklist():
    """Return the current blocklist."""
    return {"blocked_ips": sorted(load_blocked())}
