"""IOC enrichment via AbuseIPDB threat intelligence API."""

import os
import json
import logging
from pathlib import Path
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)


@dataclass
class IPEnrichment:
    """Enrichment data for a single IP address."""
    ip_address: str
    abuse_score: int = 0
    country_code: str = "Unknown"
    isp: str = "Unknown"
    domain: str = "Unknown"
    usage_type: str = "Unknown"
    is_tor: bool = False
    total_reports: int = 0
    last_reported_at: Optional[str] = None
    enriched_at: str = ""
    error: Optional[str] = None

    def is_malicious(self, threshold: int = 25) -> bool:
        return self.abuse_score >= threshold


class AbuseIPDBEnricher:
    """Threat intelligence enricher using AbuseIPDB API with file-based caching."""

    API_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
    CACHE_TTL_HOURS = 24

    def __init__(self, cache_file: Optional[Path] = None, max_age_days: int = 90):
        self.api_key = os.getenv('ABUSEIPDB_API_KEY')

        if not self.api_key:
            logger.warning("ABUSEIPDB_API_KEY not set — enrichment disabled")
            self.enabled = False
        else:
            self.enabled = True

        self.max_age_days = max_age_days

        if cache_file is None:
            cache_file = Path("output") / "ioc_cache.json"
        self.cache_file = cache_file
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache = self._load_cache()

    def _load_cache(self) -> dict:
        if not self.cache_file.exists():
            return {}
        try:
            with open(self.cache_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError) as e:
            logger.warning(f"Cache file corrupted, starting fresh: {e}")
            return {}

    def _save_cache(self) -> None:
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2, default=str)
        except IOError as e:
            logger.error(f"Failed to save cache: {e}")

    def _is_cache_fresh(self, cached_data: dict) -> bool:
        enriched_at_str = cached_data.get('enriched_at')
        if not enriched_at_str:
            return False
        try:
            enriched_at = datetime.fromisoformat(enriched_at_str)
            age = datetime.now() - enriched_at
            return age < timedelta(hours=self.CACHE_TTL_HOURS)
        except (ValueError, TypeError):
            return False

    def _query_api(self, ip: str) -> IPEnrichment:
        logger.info(f"Querying AbuseIPDB for {ip}")
        try:
            response = requests.get(
                self.API_ENDPOINT,
                headers={
                    'Key': self.api_key,
                    'Accept': 'application/json'
                },
                params={
                    'ipAddress': ip,
                    'maxAgeInDays': self.max_age_days,
                    'verbose': ''
                },
                timeout=10
            )
            response.raise_for_status()
            data = response.json().get('data', {})

            return IPEnrichment(
                ip_address=ip,
                abuse_score=data.get('abuseConfidenceScore', 0),
                country_code=data.get('countryCode') or "Unknown",
                isp=data.get('isp') or "Unknown",
                domain=data.get('domain') or "Unknown",
                usage_type=data.get('usageType') or "Unknown",
                is_tor=data.get('isTor', False),
                total_reports=data.get('totalReports', 0),
                last_reported_at=data.get('lastReportedAt'),
                enriched_at=datetime.now().isoformat()
            )

        except requests.exceptions.Timeout:
            logger.error(f"Timeout querying {ip}")
            return IPEnrichment(ip_address=ip, error="Timeout")
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error for {ip}: {e}")
            return IPEnrichment(ip_address=ip, error=f"HTTP {e.response.status_code}")
        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed for {ip}: {e}")
            return IPEnrichment(ip_address=ip, error=str(e))

    def enrich(self, ip: str) -> IPEnrichment:
        """Enrich a single IP address with threat intelligence data."""
        if not self.enabled:
            return IPEnrichment(ip_address=ip, error="API key not configured")

        cached = self.cache.get(ip)
        if cached and self._is_cache_fresh(cached):
            logger.debug(f"Cache hit for {ip}")
            return IPEnrichment(**cached)

        enrichment = self._query_api(ip)
        self.cache[ip] = asdict(enrichment)
        self._save_cache()
        return enrichment

    def enrich_batch(self, ips: list) -> dict:
        """Enrich multiple IPs and return a dict mapping IP to enrichment."""
        return {ip: self.enrich(ip) for ip in ips}