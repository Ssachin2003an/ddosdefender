from fastapi import FastAPI, APIRouter, HTTPException
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone
import asyncio
import socket
import time
import httpx
import math

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Define Models
class CheckRequest(BaseModel):
    url: str

class MetricSnapshot(BaseModel):
    latency_ms: Optional[float] = None
    error_rate: float
    dns_time_ms: Optional[float] = None
    tcp_time_ms: Optional[float] = None
    successful_requests: int
    failed_requests: int

class BaselineSnapshot(BaseModel):
    ewma_latency: float
    ewma_error_rate: float
    ewma_variance: float
    sample_count: int

class CheckResult(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    verdict: str  # "Normal", "Possible DDoS", "Likely DDoS"
    score: float
    reasons: List[str]
    metrics: MetricSnapshot
    baseline: Optional[BaselineSnapshot] = None
    mitigation_steps: List[str]
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

# Constants for detection
MAX_REQUESTS = 3
REQUEST_TIMEOUT = 2.0
EWMA_ALPHA = 0.3
Z_THRESHOLD_POSSIBLE = 2.0
Z_THRESHOLD_LIKELY = 4.0
ERROR_THRESHOLD_POSSIBLE = 0.2
ERROR_THRESHOLD_LIKELY = 0.5

# Mitigation recommendations
MITIGATION_LIKELY = [
    "🚨 Enable application-level rate limiting (e.g., Nginx limit_req module)",
    "☁️ Activate CDN/WAF 'Under Attack' mode (Cloudflare, AWS Shield, Fastly)",
    "📈 Scale up server capacity or enable DDoS scrubbing service",
    "🔧 Harden TCP stack: enable SYN cookies, increase backlog size",
    "🌐 Investigate DNS failures; consider using anycast DNS providers",
    "📊 Contact your hosting provider about DDoS mitigation options"
]

MITIGATION_POSSIBLE = [
    "👀 Monitor closely; increase sampling frequency",
    "🔐 Add per-endpoint rate limiting",
    "📝 Analyze server logs for repetitive patterns or suspicious IPs",
    "⚡ Review recent traffic spikes and bandwidth usage",
    "🛡️ Prepare DDoS mitigation plan in case situation escalates"
]

MITIGATION_NORMAL = [
    "✅ Continue monitoring baseline metrics",
    "📊 Collect data for trend analysis",
    "🔄 Regularly test DDoS response procedures"
]

async def measure_dns_time(hostname: str) -> Optional[float]:
    """Measure DNS resolution time"""
    try:
        start = time.time()
        socket.getaddrinfo(hostname, None)
        return (time.time() - start) * 1000
    except Exception as e:
        logger.error(f"DNS resolution failed for {hostname}: {e}")
        return None

async def measure_tcp_connect(hostname: str, port: int = 80) -> Optional[float]:
    """Measure TCP connection time"""
    try:
        start = time.time()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(hostname, port),
            timeout=REQUEST_TIMEOUT
        )
        tcp_time = (time.time() - start) * 1000
        writer.close()
        await writer.wait_closed()
        return tcp_time
    except Exception as e:
        logger.error(f"TCP connect failed for {hostname}:{port}: {e}")
        return None

async def perform_http_requests(url: str) -> MetricSnapshot:
    """Perform safe HTTP requests and measure metrics"""
    latencies = []
    successful = 0
    failed = 0
    
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
        for i in range(MAX_REQUESTS):
            try:
                start = time.time()
                response = await client.head(url)
                latency = (time.time() - start) * 1000
                
                if response.status_code < 500:
                    latencies.append(latency)
                    successful += 1
                else:
                    failed += 1
            except httpx.TimeoutException:
                failed += 1
                logger.warning(f"Request {i+1} timed out for {url}")
            except Exception as e:
                failed += 1
                logger.error(f"Request {i+1} failed for {url}: {e}")
    
    median_latency = sorted(latencies)[len(latencies)//2] if latencies else None
    error_rate = failed / MAX_REQUESTS
    
    return MetricSnapshot(
        latency_ms=median_latency,
        error_rate=error_rate,
        successful_requests=successful,
        failed_requests=failed
    )

async def get_baseline(url: str) -> Optional[Dict[str, Any]]:
    """Retrieve baseline data from database"""
    baseline = await db.baselines.find_one({"url": url})
    return baseline

async def update_baseline(url: str, metrics: MetricSnapshot):
    """Update EWMA baseline with new metrics"""
    baseline = await get_baseline(url)
    
    if not baseline:
        # Initialize baseline
        baseline = {
            "url": url,
            "ewma_latency": metrics.latency_ms or 100.0,
            "ewma_error_rate": metrics.error_rate,
            "ewma_variance": 100.0,
            "sample_count": 1,
            "updated_at": datetime.now(timezone.utc).isoformat()
        }
    else:
        # Update EWMA
        if metrics.latency_ms:
            old_latency = baseline["ewma_latency"]
            baseline["ewma_latency"] = EWMA_ALPHA * metrics.latency_ms + (1 - EWMA_ALPHA) * old_latency
            
            # Update variance
            variance = (metrics.latency_ms - old_latency) ** 2
            baseline["ewma_variance"] = EWMA_ALPHA * variance + (1 - EWMA_ALPHA) * baseline.get("ewma_variance", 100.0)
        
        baseline["ewma_error_rate"] = EWMA_ALPHA * metrics.error_rate + (1 - EWMA_ALPHA) * baseline["ewma_error_rate"]
        baseline["sample_count"] = baseline.get("sample_count", 0) + 1
        baseline["updated_at"] = datetime.now(timezone.utc).isoformat()
    
    await db.baselines.update_one(
        {"url": url},
        {"$set": baseline},
        upsert=True
    )
    
    return baseline

def classify_threat(metrics: MetricSnapshot, baseline: Optional[Dict[str, Any]]) -> tuple[str, float, List[str]]:
    """Classify threat level based on metrics and baseline"""
    reasons = []
    score = 0.0
    
    # DNS/TCP failures
    if metrics.dns_time_ms is None:
        reasons.append("DNS resolution failed")
        score += 50.0
    
    if metrics.tcp_time_ms is None:
        reasons.append("TCP connection failed")
        score += 50.0
    
    # High error rate
    if metrics.error_rate >= ERROR_THRESHOLD_LIKELY:
        reasons.append(f"Critical error rate: {metrics.error_rate*100:.0f}%")
        score += 40.0
    elif metrics.error_rate >= ERROR_THRESHOLD_POSSIBLE:
        reasons.append(f"Elevated error rate: {metrics.error_rate*100:.0f}%")
        score += 20.0
    
    # Latency analysis
    if baseline and metrics.latency_ms:
        ewma_latency = baseline["ewma_latency"]
        ewma_variance = baseline.get("ewma_variance", 100.0)
        std_dev = math.sqrt(ewma_variance) if ewma_variance > 0 else 10.0
        
        z_score = (metrics.latency_ms - ewma_latency) / std_dev if std_dev > 0 else 0
        
        if z_score > Z_THRESHOLD_LIKELY:
            reasons.append(f"Latency spike: {metrics.latency_ms:.0f}ms (baseline: {ewma_latency:.0f}ms)")
            score += 30.0
        elif z_score > Z_THRESHOLD_POSSIBLE:
            reasons.append(f"Increased latency: {metrics.latency_ms:.0f}ms (baseline: {ewma_latency:.0f}ms)")
            score += 15.0
    elif metrics.latency_ms and metrics.latency_ms > 5000:
        reasons.append(f"High latency detected: {metrics.latency_ms:.0f}ms")
        score += 25.0
    
    # Classification
    if score >= 50 or metrics.dns_time_ms is None or metrics.tcp_time_ms is None:
        verdict = "Likely DDoS"
    elif score >= 20:
        verdict = "Possible DDoS"
    else:
        verdict = "Normal"
        if not reasons:
            reasons.append("All metrics within normal range")
    
    return verdict, score, reasons

@api_router.post("/check", response_model=CheckResult)
async def check_for_attacks(request: CheckRequest):
    """Check if a website is under DDoS attack"""
    url = request.url.strip()
    
    # Basic URL validation
    if not url.startswith(('http://', 'https://')):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")
    
    try:
        # Extract hostname for DNS/TCP tests
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        
        # Measure DNS and TCP
        dns_time = await measure_dns_time(hostname)
        tcp_time = await measure_tcp_connect(hostname, port) if dns_time else None
        
        # Perform HTTP requests
        metrics = await perform_http_requests(url)
        metrics.dns_time_ms = dns_time
        metrics.tcp_time_ms = tcp_time
        
        # Get baseline and classify
        baseline = await get_baseline(url)
        verdict, score, reasons = classify_threat(metrics, baseline)
        
        # Update baseline
        updated_baseline = await update_baseline(url, metrics)
        
        # Select mitigation steps
        if verdict == "Likely DDoS":
            mitigation_steps = MITIGATION_LIKELY
        elif verdict == "Possible DDoS":
            mitigation_steps = MITIGATION_POSSIBLE
        else:
            mitigation_steps = MITIGATION_NORMAL
        
        # Create result
        result = CheckResult(
            url=url,
            verdict=verdict,
            score=score,
            reasons=reasons,
            metrics=metrics,
            baseline=BaselineSnapshot(
                ewma_latency=updated_baseline["ewma_latency"],
                ewma_error_rate=updated_baseline["ewma_error_rate"],
                ewma_variance=updated_baseline.get("ewma_variance", 100.0),
                sample_count=updated_baseline["sample_count"]
            ),
            mitigation_steps=mitigation_steps
        )
        
        # Store result (keep last 10 per URL)
        result_dict = result.model_dump()
        result_dict['timestamp'] = result_dict['timestamp'].isoformat()
        await db.check_results.insert_one(result_dict)
        
        # Keep only last 10 results per URL
        all_results = await db.check_results.find({"url": url}).sort("timestamp", -1).to_list(None)
        if len(all_results) > 10:
            old_ids = [r["_id"] for r in all_results[10:]]
            await db.check_results.delete_many({"_id": {"$in": old_ids}})
        
        return result
        
    except Exception as e:
        logger.error(f"Error checking {url}: {e}")
        raise HTTPException(status_code=500, detail=f"Error performing check: {str(e)}")

@api_router.get("/history/{url:path}", response_model=List[CheckResult])
async def get_history(url: str):
    """Get historical check results for a URL"""
    results = await db.check_results.find(
        {"url": url},
        {"_id": 0}
    ).sort("timestamp", -1).limit(10).to_list(10)
    
    # Convert ISO timestamps back to datetime
    for result in results:
        if isinstance(result['timestamp'], str):
            result['timestamp'] = datetime.fromisoformat(result['timestamp'])
    
    return results

@api_router.get("/")
async def root():
    return {"message": "DDoS Defender API", "status": "operational"}

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
