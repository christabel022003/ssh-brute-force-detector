
from collections import defaultdict, deque

from dataclasses import dataclass, field

from datetime import datetime, timedelta

from enum import Enum

from typing import Iterable, Optional

from .parser import FailedLoginAttempt

CRITICAL_USERS = {
    'root',
    'admin',
    'administrator',
    'sa',
    'oracle',
    'postgres',
    'mysql',
    'sysadmin',
}



class Severity(Enum):
   
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    def upgrade(self, levels: int = 1) -> 'Severity':
       
        order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        current_idx = order.index(self)
      
        new_idx = min(current_idx + levels, len(order) - 1)
        return order[new_idx]


@dataclass
class BruteForceAlert:
  
    source_ip: str                                         
    attempt_count: int                                      
    first_seen: datetime                                    
    last_seen: datetime                                     
    targeted_users: set = field(default_factory=set)        
    severity: Severity = Severity.LOW                       
    attack_type: str = "Standard Brute Force"               
    mitre_technique: str = "T1110.001"                     

    has_critical_target: bool = False
   

    context_factors: list = field(default_factory=list)
 

    severity_upgraded: bool = False
    

    def duration_seconds(self) -> float:
        """Berapa lama durasi serangan dari awal sampai akhir, dalam detik."""
        return (self.last_seen - self.first_seen).total_seconds()

    def critical_users_targeted(self) -> set:
       
        return self.targeted_users & CRITICAL_USERS


class BruteForceDetector:
   

    def __init__(self,
                 window_minutes: int = 5,
                 threshold_low: int = 5,
                 threshold_medium: int = 10,
                 threshold_high: int = 20,
                 threshold_critical: int = 50):
        
        self.window = timedelta(minutes=window_minutes)
        self.thresholds = {
            Severity.LOW: threshold_low,
            Severity.MEDIUM: threshold_medium,
            Severity.HIGH: threshold_high,
            Severity.CRITICAL: threshold_critical,
        }
       
        self.ip_attempts = defaultdict(deque)

    def _classify_severity(self, count: int) -> Optional[Severity]:
        
        if count >= self.thresholds[Severity.CRITICAL]:
            return Severity.CRITICAL
        elif count >= self.thresholds[Severity.HIGH]:
            return Severity.HIGH
        elif count >= self.thresholds[Severity.MEDIUM]:
            return Severity.MEDIUM
        elif count >= self.thresholds[Severity.LOW]:
            return Severity.LOW
        return None   

    def _prune_old_attempts(self, ip: str, current_time: datetime):
       
        cutoff = current_time - self.window
        attempts = self.ip_attempts[ip]
        while attempts and attempts[0].timestamp < cutoff:
            attempts.popleft()

    def _calculate_context_score(self,
                                 alert: BruteForceAlert,
                                 enrichment=None) -> tuple:
    
        score = 0
        factors = []  
        critical_targets = alert.targeted_users & CRITICAL_USERS

        if critical_targets:
            score += 2
           
            factors.append(f"Critical users targeted: {', '.join(critical_targets)}")

            if len(critical_targets) > 1:
                score += 1
                factors.append("Multiple critical users — systematic attack pattern")

        
        if len(alert.targeted_users) > 5:
            score += 1
            factors.append(f"Broad spray attack — {len(alert.targeted_users)} users targeted")

       
        if enrichment and not enrichment.error:

            
            if enrichment.is_tor:
                score += 2
                factors.append("IP from Tor exit node — anonymized attacker")

            
            if enrichment.abuse_score >= 75:
                score += 2
                factors.append(
                    f"High abuse score: {enrichment.abuse_score}/100 — known attacker"
                )
            
            elif enrichment.abuse_score >= 50:
                score += 1
                factors.append(f"Moderate abuse score: {enrichment.abuse_score}/100")

            if enrichment.usage_type and "data" in enrichment.usage_type.lower():
                score += 1
                factors.append(f"Source from datacenter/hosting — likely automated")

        return score, factors

    def process_attempt(self, attempt: FailedLoginAttempt) -> Optional[BruteForceAlert]:
        
        self.ip_attempts[attempt.source_ip].append(attempt)

        self._prune_old_attempts(attempt.source_ip, attempt.timestamp)

        current_attempts = list(self.ip_attempts[attempt.source_ip])
        count = len(current_attempts)

        severity = self._classify_severity(count)

        if severity is None:
            return None


        targeted_users = {a.target_user for a in current_attempts}

        return BruteForceAlert(
            source_ip=attempt.source_ip,
            attempt_count=count,
            first_seen=current_attempts[0].timestamp,
            last_seen=current_attempts[-1].timestamp,
            targeted_users=targeted_users,
            severity=severity,
            
            has_critical_target=bool(targeted_users & CRITICAL_USERS),
        )

    def apply_context_to_alert(self,
                               alert: BruteForceAlert,
                               enrichment=None) -> BruteForceAlert:
   
        score, factors = self._calculate_context_score(alert, enrichment)

        alert.context_factors = factors

        if score >= 4:
            new_severity = alert.severity.upgrade(2)
        elif score >= 2:
            new_severity = alert.severity.upgrade(1)
        else:
            new_severity = alert.severity  # tidak berubah

        if new_severity != alert.severity:
            alert.severity_upgraded = True
            alert.severity = new_severity

        return alert

    def detect_from_log(self,
                        attempts: Iterable[FailedLoginAttempt]) -> list:
      
        alerts = {}

        for attempt in attempts:
            alert = self.process_attempt(attempt)

            if alert:
                existing = alerts.get(alert.source_ip)
                # Update kalau:
                # - Belum ada alert (existing None), ATAU
                # - Alert baru lebih banyak attempt-nya
                if not existing or alert.attempt_count > existing.attempt_count:
                    alerts[alert.source_ip] = alert

       
        return sorted(alerts.values(),
                      key=lambda a: a.attempt_count, reverse=True)