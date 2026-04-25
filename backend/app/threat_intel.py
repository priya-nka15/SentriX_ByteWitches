import os
import aiohttp
import logging
from datetime import datetime, timedelta
from ipaddress import ip_address

logger = logging.getLogger(__name__)

async def check_ip_reputation(ip: str, db, IpReputationCache) -> int:
    try:
        # Check if local or private
        ip_obj = ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return 0
    except ValueError:
        return 0

    # Check cache
    cached = db.query(IpReputationCache).filter(IpReputationCache.ip_address == ip).first()
    if cached:
        if datetime.utcnow() - cached.checked_at < timedelta(hours=24):
            return cached.abuse_score
        else:
            db.delete(cached)
            db.commit()

    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key or api_key == "your_key_here":
        logger.warning("ABUSEIPDB_API_KEY not configured properly. Skipping IP reputation check.")
        return 0

    url = "https://api.abuseipdb.com/api/v2/check"
    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90"
    }
    headers = {
        "Accept": "application/json",
        "Key": api_key
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, params=params, timeout=5) as response:
                if response.status == 200:
                    data = await response.json()
                    score = data.get("data", {}).get("abuseConfidenceScore", 0)
                    reports = data.get("data", {}).get("totalReports", 0)
                    
                    new_cache = IpReputationCache(
                        ip_address=ip,
                        abuse_score=score,
                        total_reports=reports
                    )
                    db.add(new_cache)
                    db.commit()
                    return score
                else:
                    logger.warning(f"AbuseIPDB API returned status {response.status}")
                    return 0
    except Exception as e:
        logger.warning(f"Failed to check IP reputation: {str(e)}")
        return 0
