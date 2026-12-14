from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import random
import re
import sys
import time
import uuid
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum, auto
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union, AsyncIterator
from urllib.parse import urljoin, urlparse, parse_qs

import httpx
from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

__version__ = "4.0.0"
__all__ = [
    "WolfStatClient",
    "WolfStatConfig",
    "WolfStatError",
    "RiskReport",
    "UserMetrics",
    "run_cli",
]

# ============================================================================
# Logging & Configuration
# ============================================================================

class StructuredLogger:
    """JSON structured logger for observability."""
    def __init__(self, name: str, log_file: Optional[Path] = None):
        self.name = name
        self.log_file = log_file
        self._logger = logging.getLogger(name)
        self._logger.propagate = False
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter('%(message)s'))
        self._logger.addHandler(handler)
        if log_file:
            file_handler = logging.FileHandler(log_file)
            file_handler.setFormatter(logging.Formatter('%(message)s'))
            self._logger.addHandler(file_handler)

    def _log(self, level: int, msg: str, **kwargs):
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "logger": self.name,
            "level": logging.getLevelName(level),
            "message": msg,
            **kwargs
        }
        self._logger.log(level, json.dumps(payload))

    def debug(self, msg: str, **kwargs): self._log(logging.DEBUG, msg, **kwargs)
    def info(self, msg: str, **kwargs): self._log(logging.INFO, msg, **kwargs)
    def warning(self, msg: str, **kwargs): self._log(logging.WARNING, msg, **kwargs)
    def error(self, msg: str, **kwargs): self._log(logging.ERROR, msg, **kwargs)
    def critical(self, msg: str, **kwargs): self._log(logging.CRITICAL, msg, **kwargs)

logger = StructuredLogger("wolfstat")

# ============================================================================
# Exceptions
# ============================================================================

class WolfStatError(Exception):
    def __init__(self, message: str, code: Optional[str] = None):
        self.message = message
        self.code = code
        super().__init__(message)

class ConfigurationError(WolfStatError): pass
class AuthenticationError(WolfStatError): pass
class TransportError(WolfStatError): pass
class CircuitBreakerError(TransportError): pass
class TargetNotFoundError(WolfStatError): pass
class ValidationError(WolfStatError): pass
class EncryptionError(WolfStatError): pass
class RateLimitError(TransportError): pass
class AsyncTypeError(WolfStatError): pass
class ConnectorError(WolfStatError): pass
class DiscoveryError(WolfStatError): pass

# ============================================================================
# Core Configuration
# ============================================================================

@dataclass
class RetryPolicy:
    max_retries: int = 3
    base_delay: float = 0.5
    max_delay: float = 60.0
    exponential_base: float = 2.0
    retry_on_status: List[int] = field(default_factory=lambda: [429, 500, 502, 503, 504])

@dataclass
class CircuitBreakerConfig:
    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 3

@dataclass
class CacheConfig:
    ttl_seconds: int = 3600
    max_size: int = 1000

@dataclass
class RateLimitConfig:
    max_requests_per_second: int = 10
    burst_size: int = 20

@dataclass
class SafeModeConfig:
    enabled: bool = True
    max_requests_per_target: int = 20
    polite_delay: float = 0.1
    respect_robots_txt: bool = True

@dataclass
class DiscoveryConfig:
    max_depth: int = 3
    max_endpoints: int = 30
    wordlist: List[str] = field(default_factory=lambda: [
        "users", "user", "profiles", "profile", "stats", "statistics",
        "info", "data", "details", "lookup", "get", "fetch", "search",
        "id", "uid", "username", "login"
    ])
    parameters: List[str] = field(default_factory=lambda: [
        "id", "user_id", "userId", "username", "login", "uid", "profile_id"
    ])
    recursive: bool = True
    fuzz_ratio: float = 0.3  # percentage of wordlist to fuzz combinations

@dataclass
class WolfStatConfig:
    api_key: Optional[str] = None
    api_url: str = "https://api.funstat.com/v1"
    timeout: float = 30.0
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    safe_mode: SafeModeConfig = field(default_factory=SafeModeConfig)
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    vault_key: Optional[str] = None
    vault_key_file: Optional[Path] = None
    risk_weights: Dict[str, float] = field(default_factory=lambda: {
        "message_weight": 0.25,
        "group_weight": 0.35,
        "activity_weight": 0.10,
        "bot_multiplier": 2.0,
        "admin_weight": 0.30,
    })
    demo_mode: bool = False
    auto_generate_vault_key: bool = True
    min_confidence_threshold: float = 0.3
    connector_weights: Dict[str, float] = field(default_factory=lambda: {
        "telegram_mock": 0.9,
        "social_graph_mock": 0.7,
        "osint_mock": 0.6,
        "whois_mock": 0.5,
        "web_scraping": 0.4,
    })
    observability: Dict[str, Any] = field(default_factory=lambda: {
        "log_file": None,
        "metrics_export_webhook": None,
        "export_format": "json"
    })

    @classmethod
    def from_env(cls) -> "WolfStatConfig":
        api_key = os.getenv("WOLFSTAT_API_KEY")
        api_url = os.getenv("WOLFSTAT_API_URL", "https://api.funstat.com/v1")
        vault_key = os.getenv("WOLFSTAT_VAULT_KEY")
        vault_key_file = os.getenv("WOLFSTAT_VAULT_KEY_FILE")
        if vault_key_file:
            vault_key_file = Path(vault_key_file)
        demo_mode = os.getenv("WOLFSTAT_DEMO_MODE", "").lower() == "true"
        safe_mode = os.getenv("WOLFSTAT_SAFE_MODE", "true").lower() == "true"
        if not api_key and not demo_mode:
            api_key = "demo-key-placeholder"
            demo_mode = True
        return cls(
            api_key=api_key,
            api_url=api_url,
            vault_key=vault_key,
            vault_key_file=vault_key_file,
            demo_mode=demo_mode,
            safe_mode=SafeModeConfig(enabled=safe_mode)
        )

# ============================================================================
# Encryption Vault
# ============================================================================

class Vault:
    def __init__(self, config: WolfStatConfig):
        self._cipher: Optional[Fernet] = None
        self._config = config
        self._initialize_cipher()

    def _initialize_cipher(self) -> None:
        key = self._config.vault_key
        if key is None and self._config.vault_key_file:
            try:
                key = self._config.vault_key_file.read_text().strip()
            except Exception as e:
                raise ConfigurationError(f"Vault key file error: {e}")
        if key is None and self._config.auto_generate_vault_key:
            key = Fernet.generate_key().decode()
            os.environ["WOLFSTAT_VAULT_KEY"] = key
            logger.info("Auto-generated vault key")
        if key:
            try:
                self._cipher = Fernet(key.encode())
                test = b"wolfstat_validation"
                assert self._cipher.decrypt(self._cipher.encrypt(test)) == test
            except Exception as e:
                raise ConfigurationError(f"Invalid vault key: {e}")
        else:
            raise ConfigurationError("No vault key provided and auto_generate is False")

    def seal(self, plaintext: Union[str, bytes]) -> str:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        if not self._cipher:
            raise EncryptionError("Vault not initialized")
        return self._cipher.encrypt(plaintext).decode()

    def unseal(self, ciphertext: str) -> str:
        if not self._cipher:
            raise EncryptionError("Vault not initialized")
        try:
            return self._cipher.decrypt(ciphertext.encode()).decode()
        except InvalidToken as e:
            raise EncryptionError(f"Decryption failed: {e}")

# ============================================================================
# Caching Layer (Multi-key enhanced)
# ============================================================================

class MultiKeyCache:
    """Cache with support for compound keys and TTL."""
    def __init__(self, config: CacheConfig):
        self._cache: Dict[str, Tuple[float, Any]] = {}
        self._ttl = config.ttl_seconds
        self._max_size = config.max_size
        self._lock = asyncio.Lock()
        self._hits = 0
        self._misses = 0

    def _make_key(self, *parts: str) -> str:
        return hashlib.md5(":".join(parts).encode()).hexdigest()

    async def get(self, *key_parts: str) -> Optional[Any]:
        key = self._make_key(*key_parts)
        async with self._lock:
            if key in self._cache:
                ts, value = self._cache[key]
                if time.time() - ts < self._ttl:
                    self._hits += 1
                    return value
                del self._cache[key]
            self._misses += 1
            return None

    async def set(self, value: Any, *key_parts: str) -> None:
        key = self._make_key(*key_parts)
        async with self._lock:
            if len(self._cache) >= self._max_size:
                sorted_items = sorted(self._cache.items(), key=lambda x: x[1][0])
                for old_key, _ in sorted_items[:max(1, len(self._cache) // 10)]:
                    del self._cache[old_key]
            self._cache[key] = (time.time(), value)

    async def invalidate(self, *key_parts: str) -> None:
        key = self._make_key(*key_parts)
        async with self._lock:
            self._cache.pop(key, None)

    async def clear(self) -> None:
        async with self._lock:
            self._cache.clear()

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "size": len(self._cache),
            "hits": self._hits,
            "misses": self._misses,
            "hit_ratio": self._hits / (self._hits + self._misses) if (self._hits + self._misses) > 0 else 0.0,
        }

# ============================================================================
# Resiliency Patterns (Circuit Breaker, Rate Limiter)
# ============================================================================

class CircuitState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

class CircuitBreaker:
    def __init__(self, name: str, config: CircuitBreakerConfig):
        self.name = name
        self.config = config
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._last_failure_time = 0.0
        self._half_open_successes = 0
        self._lock = asyncio.Lock()

    async def call(self, coro):
        if not asyncio.iscoroutine(coro):
            raise AsyncTypeError(f"CircuitBreaker.call expects a coroutine, got {type(coro)}")
        await self._check_state()
        try:
            result = await coro
            await self._record_success()
            return result
        except Exception as e:
            await self._record_failure()
            raise e

    async def _check_state(self):
        async with self._lock:
            if self._state == CircuitState.OPEN:
                if time.time() - self._last_failure_time > self.config.recovery_timeout:
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_successes = 0
                    logger.debug(f"Circuit {self.name} moving to HALF_OPEN")
                else:
                    raise CircuitBreakerError(f"Circuit {self.name} is OPEN")
            elif self._state == CircuitState.HALF_OPEN:
                if self._half_open_successes >= self.config.half_open_max_calls:
                    self._state = CircuitState.CLOSED
                    self._failure_count = 0
                    logger.debug(f"Circuit {self.name} moving to CLOSED")

    async def _record_success(self):
        async with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_successes += 1
            else:
                self._failure_count = 0

    async def _record_failure(self):
        async with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                logger.warning(f"Circuit {self.name} opened after failure in HALF_OPEN")
            elif self._failure_count >= self.config.failure_threshold:
                self._state = CircuitState.OPEN
                logger.warning(f"Circuit {self.name} opened after {self._failure_count} failures")

class RateLimiter:
    def __init__(self, config: RateLimitConfig):
        self._max_rate = config.max_requests_per_second
        self._burst = config.burst_size
        self._tokens = self._burst
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            new_tokens = elapsed * self._max_rate
            self._tokens = min(self._burst, self._tokens + new_tokens)
            self._last_refill = now
            if self._tokens >= 1:
                self._tokens -= 1
                return
            wait_time = (1 - self._tokens) / self._max_rate
            await asyncio.sleep(wait_time)
            self._tokens = 0
            self._last_refill = time.monotonic()

# ============================================================================
# Async Worker Pool & Queue System
# ============================================================================

class TaskPriority(Enum):
    HIGH = 0
    NORMAL = 1
    LOW = 2

@dataclass(order=True)
class PrioritizedTask:
    priority: TaskPriority
    task_id: str = field(compare=False)
    coro: Any = field(compare=False)
    enqueued_at: float = field(default_factory=time.time, compare=False)

class WorkerPool:
    def __init__(self, max_workers: int = 10, queue_size: int = 1000):
        self.max_workers = max_workers
        self.queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=queue_size)
        self._workers: List[asyncio.Task] = []
        self._running = False
        self._results: Dict[str, Any] = {}
        self._lock = asyncio.Lock()
        self._metrics = {
            "submitted": 0,
            "completed": 0,
            "failed": 0,
        }

    async def start(self):
        self._running = True
        for i in range(self.max_workers):
            task = asyncio.create_task(self._worker(i))
            self._workers.append(task)

    async def stop(self):
        self._running = False
        for w in self._workers:
            w.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    async def submit(self, task_id: str, coro, priority: TaskPriority = TaskPriority.NORMAL):
        self._metrics["submitted"] += 1
        task = PrioritizedTask(priority=priority, task_id=task_id, coro=coro)
        await self.queue.put(task)

    async def _worker(self, worker_id: int):
        while self._running:
            try:
                task = await asyncio.wait_for(self.queue.get(), timeout=0.5)
                try:
                    result = await task.coro
                    async with self._lock:
                        self._results[task.task_id] = result
                        self._metrics["completed"] += 1
                except Exception as e:
                    async with self._lock:
                        self._results[task.task_id] = e
                        self._metrics["failed"] += 1
                        logger.error(f"Task {task.task_id} failed", error=str(e))
                finally:
                    self.queue.task_done()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    async def gather_results(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        if timeout:
            await asyncio.wait_for(self.queue.join(), timeout=timeout)
        else:
            await self.queue.join()
        return self._results

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            **self._metrics,
            "queue_size": self.queue.qsize(),
            "workers": len(self._workers),
            "running": self._running,
        }

# ============================================================================
# Enhanced Metrics Collector (Observability)
# ============================================================================

class MetricsCollector:
    def __init__(self):
        self._counters: Dict[str, int] = {}
        self._histograms: Dict[str, List[float]] = {}
        self._gauges: Dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def increment(self, name: str, value: int = 1, tags: Optional[Dict[str, str]] = None):
        key = self._tagged_key(name, tags)
        async with self._lock:
            self._counters[key] = self._counters.get(key, 0) + value

    async def observe(self, name: str, value: float, tags: Optional[Dict[str, str]] = None):
        key = self._tagged_key(name, tags)
        async with self._lock:
            if key not in self._histograms:
                self._histograms[key] = []
            self._histograms[key].append(value)

    async def gauge(self, name: str, value: float, tags: Optional[Dict[str, str]] = None):
        key = self._tagged_key(name, tags)
        async with self._lock:
            self._gauges[key] = value

    def _tagged_key(self, name: str, tags: Optional[Dict[str, str]] = None) -> str:
        if not tags:
            return name
        tag_str = ",".join(f"{k}={v}" for k, v in sorted(tags.items()))
        return f"{name}[{tag_str}]"

    async def snapshot(self) -> Dict[str, Any]:
        async with self._lock:
            hist_snap = {}
            for name, values in self._histograms.items():
                if values:
                    hist_snap[name] = {
                        "min": min(values),
                        "max": max(values),
                        "avg": sum(values) / len(values),
                        "p50": sorted(values)[len(values)//2],
                        "count": len(values),
                    }
            return {
                "counters": dict(self._counters),
                "histograms": hist_snap,
                "gauges": dict(self._gauges),
            }

    async def export(self, webhook_url: Optional[str] = None):
        data = await self.snapshot()
        if webhook_url:
            async with httpx.AsyncClient() as client:
                await client.post(webhook_url, json=data)
        return data

# ============================================================================
# Event Bus
# ============================================================================

class EventBus:
    def __init__(self):
        self._subscribers: Dict[str, List[Callable]] = {}
        self._lock = asyncio.Lock()

    async def subscribe(self, event_type: str, callback: Callable):
        async with self._lock:
            if event_type not in self._subscribers:
                self._subscribers[event_type] = []
            self._subscribers[event_type].append(callback)

    async def publish(self, event_type: str, data: Any = None):
        async with self._lock:
            callbacks = self._subscribers.get(event_type, [])
        for cb in callbacks:
            try:
                if asyncio.iscoroutinefunction(cb):
                    await cb(data)
                else:
                    cb(data)
            except Exception as e:
                logger.error(f"Event handler error for {event_type}", error=str(e))

# ============================================================================
# Data Models (UserMetrics, RiskEvaluation, RiskReport)
# ============================================================================

class UserMetrics(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: int = Field(alias="id")
    username: Optional[str] = Field(default=None)
    is_bot: bool = Field(alias="is_bot")
    total_messages: int = Field(default=0, alias="total_msg_count")
    groups_count: int = Field(default=0, alias="total_groups")
    usernames_history: int = Field(default=0, alias="usernames_count")
    account_age_days: Optional[int] = Field(default=None)
    avg_messages_per_day: Optional[float] = Field(default=None)
    # Additional fields for multi-source
    registration_date: Optional[str] = None
    last_active: Optional[str] = None
    phone_number_hash: Optional[str] = None
    email_domain: Optional[str] = None
    linked_social_accounts: Dict[str, Optional[str]] = Field(default_factory=dict)

    @field_validator("total_messages", "groups_count", "usernames_history", mode="before")
    @classmethod
    def ensure_non_negative(cls, v: Any) -> int:
        return max(0, int(v) if v is not None else 0)

class RiskEvaluation(BaseModel):
    risk_score: float = Field(ge=0.0, le=100.0)
    threat_level: str
    anomalies_detected: bool
    confidence: float = Field(ge=0.0, le=1.0)
    timestamp: str
    contributing_factors: List[str] = Field(default_factory=list)
    rule_breakdown: Dict[str, float] = Field(default_factory=dict)
    # Enhanced fields
    anomaly_explanation: Optional[str] = None
    z_scores: Dict[str, float] = Field(default_factory=dict)
    baseline_cohort: Optional[str] = None
    graph_risk_propagation: Optional[float] = None

class SourceAttribution(BaseModel):
    source_name: str
    confidence: float
    provided_fields: List[str]
    raw_data_sample: Optional[Dict[str, Any]] = None

class RiskReport(BaseModel):
    subject: UserMetrics
    evaluation: RiskEvaluation
    metadata: Dict[str, Any]
    report_uuid: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_attributions: List[SourceAttribution] = Field(default_factory=list)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)

# ============================================================================
# Base Connector Interface (Plugin-based)
# ============================================================================

class BaseConnector(ABC):
    """Abstract base for all data source connectors."""
    name: str = "base"
    confidence_weight: float = 0.5  # default trust

    def __init__(self, config: WolfStatConfig):
        self.config = config
        self._metrics = MetricsCollector()

    @abstractmethod
    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        """Discover endpoints and fetch initial data for a target.
        Returns list of (endpoint, data, confidence)."""
        pass

    @abstractmethod
    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        """Direct fetch for a target with optional endpoint hint."""
        pass

    async def validate_response(self, data: Dict[str, Any]) -> bool:
        """Check if response contains usable user data."""
        if not data:
            return False
        inner = data.get("data", data)
        if isinstance(inner, dict):
            # At least one identifier
            if any(k in inner for k in ["id", "user_id", "userId", "uid", "username"]):
                return True
        return False

    def extract_fields(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract relevant user fields from response."""
        inner = data.get("data", data)
        if not isinstance(inner, dict):
            return {}
        return {
            k: v for k, v in inner.items()
            if k in ["id", "user_id", "userId", "uid", "username", "is_bot", "bot",
                     "total_msg_count", "total_messages", "messages", "total_groups",
                     "groups_count", "usernames_count", "usernames_history",
                     "account_age_days", "avg_msg_per_day", "registration_date",
                     "last_active", "phone", "email", "linked_accounts"]
        }

# ============================================================================
# Concrete Connectors (Mock implementations)
# ============================================================================

class TelegramMockConnector(BaseConnector):
    name = "telegram_mock"
    confidence_weight = 0.9

    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        endpoints = [
            f"users/{target}",
            f"getUser/{target}",
            f"telegram/users/{target}",
        ]
        results = []
        for ep in endpoints:
            data = await self.fetch(target, ep)
            if data:
                results.append((ep, data, self.confidence_weight))
        return results

    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        await asyncio.sleep(random.uniform(0.01, 0.05))
        seed = int(hashlib.md5(f"tg:{target}".encode()).hexdigest(), 16) % 10000
        random.seed(seed)
        return {
            "data": {
                "id": int(target) if target.isdigit() else seed,
                "username": f"tg_{target}",
                "is_bot": random.random() > 0.9,
                "total_msg_count": random.randint(50, 15000),
                "total_groups": random.randint(1, 300),
                "usernames_count": random.randint(0, 10),
                "account_age_days": random.randint(10, 2000),
                "avg_msg_per_day": random.uniform(1, 300),
                "registration_date": (datetime.now() - timedelta(days=random.randint(10,2000))).isoformat(),
                "last_active": datetime.now().isoformat(),
            }
        }

class SocialGraphMockConnector(BaseConnector):
    name = "social_graph_mock"
    confidence_weight = 0.7

    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        return [("graph/user", await self.fetch(target), self.confidence_weight)]

    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        await asyncio.sleep(random.uniform(0.02, 0.06))
        seed = int(hashlib.md5(f"sg:{target}".encode()).hexdigest(), 16) % 10000
        random.seed(seed)
        linked = {}
        if random.random() > 0.5:
            linked["instagram"] = f"insta_{target}"
        if random.random() > 0.5:
            linked["twitter"] = f"tw_{target}"
        return {
            "data": {
                "id": int(target) if target.isdigit() else seed,
                "username": f"graph_{target}",
                "is_bot": random.random() > 0.95,
                "total_groups": random.randint(0, 100),
                "linked_social_accounts": linked,
                "friends_count": random.randint(10, 5000),
                "follower_count": random.randint(10, 10000),
            }
        }

class OSINTMockConnector(BaseConnector):
    name = "osint_mock"
    confidence_weight = 0.6

    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        return [("osint/search", await self.fetch(target), self.confidence_weight)]

    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        await asyncio.sleep(random.uniform(0.03, 0.07))
        seed = int(hashlib.md5(f"osint:{target}".encode()).hexdigest(), 16) % 10000
        random.seed(seed)
        return {
            "data": {
                "username": target,
                "is_bot": False,
                "total_messages_estimate": random.randint(100, 20000),
                "groups_estimate": random.randint(1, 150),
                "email_domain": random.choice(["gmail.com", "yahoo.com", "protonmail.com", None]),
                "aliases": [f"alias_{target}{i}" for i in range(random.randint(0,3))],
            }
        }

class WHOISMockConnector(BaseConnector):
    name = "whois_mock"
    confidence_weight = 0.5

    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        # Only if target looks like domain/phone
        if "@" in target or "." in target:
            return [("whois/lookup", await self.fetch(target), self.confidence_weight)]
        return []

    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        await asyncio.sleep(0.05)
        return {
            "data": {
                "target": target,
                "registrant": f"John Doe {hash(target)%1000}",
                "creation_date": (datetime.now() - timedelta(days=random.randint(100,2000))).isoformat(),
                "email": f"{target}@example.com",
                "country": random.choice(["US", "RU", "CN", "DE", "GB"]),
            }
        }

class WebScrapingFallbackConnector(BaseConnector):
    name = "web_scraping"
    confidence_weight = 0.4

    async def discover(self, target: str) -> List[Tuple[str, Dict[str, Any], float]]:
        return []

    async def fetch(self, target: str, endpoint_hint: Optional[str] = None) -> Dict[str, Any]:
        # Minimal mock
        return {"data": {"scraped_mentions": random.randint(0, 100)}}

# ============================================================================
# Connector Registry
# ============================================================================

class ConnectorRegistry:
    def __init__(self, config: WolfStatConfig):
        self.config = config
        self._connectors: Dict[str, BaseConnector] = {}
        self._weights = config.connector_weights
        self._initialize()

    def _initialize(self):
        # Register all available connectors
        self.register(TelegramMockConnector(self.config))
        self.register(SocialGraphMockConnector(self.config))
        self.register(OSINTMockConnector(self.config))
        self.register(WHOISMockConnector(self.config))
        self.register(WebScrapingFallbackConnector(self.config))

    def register(self, connector: BaseConnector):
        self._connectors[connector.name] = connector
        logger.debug(f"Registered connector: {connector.name}")

    def get_connector(self, name: str) -> Optional[BaseConnector]:
        return self._connectors.get(name)

    def get_all(self) -> List[BaseConnector]:
        return list(self._connectors.values())

    def get_connector_weight(self, name: str) -> float:
        base = self._connectors[name].confidence_weight if name in self._connectors else 0.5
        return self._weights.get(name, base)

# ============================================================================
# Advanced Discovery Engine (BFS, fuzzing, wordlist)
# ============================================================================

class AdvancedDiscoveryEngine:
    """Recursive endpoint discovery with fuzzing and schema inference."""
    def __init__(self, transport: 'BaseTransport', config: WolfStatConfig):
        self.transport = transport
        self.config = config
        self.discovery_config = config.discovery
        self._seen_endpoints: Set[str] = set()
        self._wordlist = self.discovery_config.wordlist
        self._params = self.discovery_config.parameters
        self._metrics = MetricsCollector()

    async def discover_endpoints(self, target: str, base_endpoints: Optional[List[str]] = None) -> List[Tuple[str, Dict[str, Any], float, str]]:
        """
        Perform BFS discovery starting from base endpoints or default patterns.
        Returns list of (endpoint, response_data, confidence, source_connector_name)
        """
        results: List[Tuple[str, Dict[str, Any], float, str]] = []
        queue = deque()
        depth = 0
        max_depth = self.discovery_config.max_depth
        max_endpoints = self.discovery_config.max_endpoints

        # Seed queue with initial endpoints
        initial = base_endpoints or [f"users/{target}", f"user/{target}"]
        for ep in initial:
            queue.append((ep, 0))

        while queue and len(results) < max_endpoints and depth <= max_depth:
            current_ep, current_depth = queue.popleft()
            if current_ep in self._seen_endpoints:
                continue
            self._seen_endpoints.add(current_ep)

            # Safe mode request limiting
            if self.config.safe_mode.enabled and len(results) >= self.config.safe_mode.max_requests_per_target:
                break

            try:
                response_data = await self._probe_endpoint(current_ep, target)
                if response_data:
                    confidence = self._calculate_response_confidence(response_data, current_ep, target)
                    if confidence > self.config.min_confidence_threshold:
                        # Determine which connector this data resembles (simple heuristic)
                        connector_name = self._infer_connector_from_response(response_data)
                        results.append((current_ep, response_data, confidence, connector_name))

                        # If recursive and depth not reached, generate variations
                        if self.discovery_config.recursive and current_depth < max_depth:
                            variations = self._generate_endpoint_variations(current_ep, response_data)
                            for var in variations:
                                if var not in self._seen_endpoints:
                                    queue.append((var, current_depth + 1))
            except Exception as e:
                logger.debug(f"Discovery probe failed for {current_ep}: {e}")
                await self._metrics.increment("discovery.errors", tags={"endpoint": current_ep})

            if self.config.safe_mode.enabled:
                await asyncio.sleep(self.config.safe_mode.polite_delay)

        await self._metrics.gauge("discovery.endpoints_found", len(results))
        return results

    async def _probe_endpoint(self, endpoint: str, target: str) -> Optional[Dict[str, Any]]:
        """Attempt to fetch data from an endpoint."""
        try:
            # Replace placeholder with target
            url_path = endpoint.replace("{target}", target)
            # Fuzz parameters
            for param in self._params:
                # Try with different parameter placements
                variants = [
                    url_path,
                    f"{url_path}?{param}={target}",
                    f"{url_path}?{param}=@{target}",
                ]
                for variant in variants:
                    try:
                        data = await self.transport.request("GET", variant)
                        if data and self._validate_response(data):
                            return data
                    except:
                        continue
            return None
        except Exception:
            return None

    def _calculate_response_confidence(self, data: Dict[str, Any], endpoint: str, target: str) -> float:
        """Score confidence based on presence of target-related fields."""
        score = 0.0
        inner = data.get("data", data)
        if not isinstance(inner, dict):
            return 0.0

        # Target appears in response
        resp_str = json.dumps(inner).lower()
        if target.lower() in resp_str:
            score += 0.3

        # Key fields present
        key_fields = ["id", "user_id", "userId", "username", "is_bot", "total_messages"]
        present = sum(1 for f in key_fields if f in inner)
        score += (present / len(key_fields)) * 0.5

        # Structure resembles user profile
        if any(k in inner for k in ["profile", "user", "data"]):
            score += 0.2

        return min(score, 1.0)

    def _validate_response(self, data: Dict[str, Any]) -> bool:
        if not data:
            return False
        inner = data.get("data", data)
        return isinstance(inner, dict) and len(inner) > 2

    def _infer_connector_from_response(self, data: Dict[str, Any]) -> str:
        """Guess which connector type based on response structure."""
        inner = data.get("data", data)
        if "linked_social_accounts" in inner:
            return "social_graph_mock"
        if "aliases" in inner or "email_domain" in inner:
            return "osint_mock"
        if "registrant" in inner or "creation_date" in inner:
            return "whois_mock"
        if "is_bot" in inner or "total_msg_count" in inner:
            return "telegram_mock"
        return "unknown"

    def _generate_endpoint_variations(self, base_endpoint: str, response_data: Dict[str, Any]) -> List[str]:
        """Produce new endpoints to probe based on response structure."""
        variations = []
        # Extract path segments
        parts = base_endpoint.split('/')
        if len(parts) > 1:
            # Fuzz with wordlist
            for word in random.sample(self._wordlist, min(3, len(self._wordlist))):
                new_parts = parts[:-1] + [word, "{target}"]
                variations.append('/'.join(new_parts))
                new_parts = parts[:-1] + [word]
                variations.append('/'.join(new_parts))

        # Add common suffixes
        suffixes = ["/stats", "/profile", "/info", "/details"]
        for suffix in suffixes:
            variations.append(base_endpoint + suffix)

        # Parameter mutations
        for param in self._params:
            variations.append(f"{base_endpoint}?{param}={{target}}")

        return variations[:10]  # limit

    async def infer_schema(self, response_samples: List[Dict[str, Any]]) -> Dict[str, str]:
        """Infer a JSON schema from multiple responses."""
        schema = {}
        for sample in response_samples:
            inner = sample.get("data", sample)
            if isinstance(inner, dict):
                for k, v in inner.items():
                    if k not in schema:
                        schema[k] = type(v).__name__
        return schema

# ============================================================================
# Intelligence Correlation Engine (Entity Resolution, Conflict Resolution)
# ============================================================================

@dataclass
class EntityRecord:
    source: str
    confidence: float
    fields: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)

class CorrelationEngine:
    """Merges data from multiple sources with weighted trust."""
    def __init__(self, config: WolfStatConfig, registry: ConnectorRegistry):
        self.config = config
        self.registry = registry
        self._entity_cache: Dict[str, Dict[str, EntityRecord]] = defaultdict(dict)

    def merge_entity_data(
        self,
        target: str,
        source_results: List[Tuple[str, Dict[str, Any], float, str]]  # (endpoint, data, confidence, connector_name)
    ) -> Tuple[UserMetrics, List[SourceAttribution]]:
        """
        Combine disparate sources into unified UserMetrics with conflict resolution.
        """
        # Group by connector
        by_connector: Dict[str, List[Tuple[Dict[str, Any], float]]] = defaultdict(list)
        for ep, data, conf, conn_name in source_results:
            by_connector[conn_name].append((data, conf))

        field_values: Dict[str, List[Tuple[Any, float, str]]] = defaultdict(list)  # field -> (value, weight, source)

        for conn_name, items in by_connector.items():
            connector_weight = self.registry.get_connector_weight(conn_name)
            for data, conf in items:
                fields = self._extract_all_fields(data)
                for fname, fval in fields.items():
                    if fval is not None:
                        combined_confidence = conf * connector_weight
                        field_values[fname].append((fval, combined_confidence, conn_name))

        # Conflict resolution: pick highest confidence value
        resolved_fields = {}
        attributions = []
        source_contrib: Dict[str, List[str]] = defaultdict(list)

        for fname, candidates in field_values.items():
            if not candidates:
                continue
            # Sort by confidence descending
            candidates.sort(key=lambda x: x[1], reverse=True)
            best_val, best_conf, best_source = candidates[0]
            resolved_fields[fname] = best_val
            source_contrib[best_source].append(fname)

        # Build UserMetrics
        metrics_data = self._normalize_metrics_fields(resolved_fields, target)
        metrics = UserMetrics.model_validate(metrics_data)

        # Build source attributions
        for source, fields in source_contrib.items():
            attributions.append(SourceAttribution(
                source_name=source,
                confidence=self.registry.get_connector_weight(source),
                provided_fields=fields,
                raw_data_sample=by_connector[source][0][0] if by_connector[source] else None
            ))

        return metrics, attributions

    def _extract_all_fields(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively flatten and extract known fields."""
        inner = data.get("data", data)
        if not isinstance(inner, dict):
            return {}
        fields = {}
        mapping = {
            "id": ["id", "user_id", "userId", "uid"],
            "username": ["username", "user", "login", "name"],
            "is_bot": ["is_bot", "bot", "isBot"],
            "total_messages": ["total_msg_count", "total_messages", "messages", "msg_count"],
            "groups_count": ["total_groups", "groups_count", "groups"],
            "usernames_history": ["usernames_count", "usernames_history", "username_changes"],
            "account_age_days": ["account_age_days", "age_days"],
            "avg_messages_per_day": ["avg_msg_per_day", "messages_per_day"],
            "registration_date": ["registration_date", "created_at", "join_date"],
            "last_active": ["last_active", "last_seen"],
            "email_domain": ["email_domain", "email"],
            "linked_social_accounts": ["linked_social_accounts", "social", "linked_accounts"],
        }
        for target_field, possible_keys in mapping.items():
            for key in possible_keys:
                if key in inner:
                    fields[target_field] = inner[key]
                    break
        return fields

    def _normalize_metrics_fields(self, fields: Dict[str, Any], fallback_id: str) -> Dict[str, Any]:
        """Ensure required fields and proper types."""
        if "id" not in fields:
            fields["id"] = int(fallback_id) if fallback_id.isdigit() else hash(fallback_id) % 1000000
        if "is_bot" not in fields:
            fields["is_bot"] = False
        fields["total_messages"] = fields.get("total_messages", 0)
        fields["groups_count"] = fields.get("groups_count", 0)
        fields["usernames_history"] = fields.get("usernames_history", 0)
        if "linked_social_accounts" in fields and isinstance(fields["linked_social_accounts"], dict):
            fields["linked_social_accounts"] = {
                k: v for k, v in fields["linked_social_accounts"].items() if v is not None
            }
        return fields

# ============================================================================
# Enhanced Hybrid Risk Engine (Rules + Statistical Anomaly Detection)
# ============================================================================

class EnhancedRiskEngine:
    def __init__(self, weights: Optional[Dict[str, float]] = None):
        self.weights = weights or {
            "message_weight": 0.25,
            "group_weight": 0.35,
            "activity_weight": 0.10,
            "bot_multiplier": 1.5,
            "admin_weight": 0.30,
        }
        # Baseline statistics for cohorts (would be loaded from DB in production)
        self.baseline_stats = {
            "human": {
                "total_messages_mean": 2000, "total_messages_std": 1500,
                "groups_count_mean": 30, "groups_count_std": 25,
                "usernames_history_mean": 1, "usernames_history_std": 1,
                "account_age_days_mean": 500, "account_age_days_std": 300,
                "avg_messages_per_day_mean": 10, "avg_messages_per_day_std": 15,
            },
            "bot": {
                "total_messages_mean": 5000, "total_messages_std": 4000,
                "groups_count_mean": 100, "groups_count_std": 80,
                "usernames_history_mean": 2, "usernames_history_std": 2,
            }
        }

    def evaluate(self, metrics: UserMetrics, attributions: List[SourceAttribution] = None) -> RiskEvaluation:
        # Rule-based component
        rule_score, factors, breakdown = self._rule_based_score(metrics)

        # Statistical anomaly component (z-scores)
        z_scores = self._compute_z_scores(metrics)
        anomaly_score, anomaly_explanation = self._anomaly_score(z_scores)

        # Combine scores: 60% rules, 40% anomaly
        combined_score = (0.6 * rule_score) + (0.4 * anomaly_score)
        combined_score = min(combined_score, 1.0)

        final_score = combined_score * 100.0

        if combined_score >= 0.8:
            threat = "CRITICAL"
        elif combined_score >= 0.6:
            threat = "ELEVATED"
        elif combined_score >= 0.3:
            threat = "MODERATE"
        else:
            threat = "LOW"

        confidence = self._compute_confidence(attributions or [])

        return RiskEvaluation(
            risk_score=round(final_score, 2),
            threat_level=threat,
            anomalies_detected=anomaly_score > 0.5,
            confidence=confidence,
            timestamp=datetime.now(timezone.utc).isoformat(),
            contributing_factors=factors,
            rule_breakdown=breakdown,
            anomaly_explanation=anomaly_explanation,
            z_scores=z_scores,
            baseline_cohort="human" if not metrics.is_bot else "bot",
            graph_risk_propagation=self._graph_propagation_estimate(metrics),
        )

    def _rule_based_score(self, metrics: UserMetrics) -> Tuple[float, List[str], Dict[str, float]]:
        total = 0.0
        factors = []
        breakdown = {}

        # Message volume
        msg_norm = min(metrics.total_messages / 5000.0, 1.0)
        msg_score = msg_norm * self.weights.get("message_weight", 0.25)
        breakdown["message_volume"] = msg_score
        total += msg_score
        if msg_norm > 0.7:
            factors.append("HIGH_MESSAGE_VOLUME")

        # Group presence
        group_norm = min(metrics.groups_count / 100.0, 1.0)
        group_score = group_norm * self.weights.get("group_weight", 0.35)
        breakdown["group_presence"] = group_score
        total += group_score
        if group_norm > 0.7:
            factors.append("WIDESPREAD_GROUP_PRESENCE")

        # Username churn
        churn_norm = min(metrics.usernames_history / 15.0, 1.0)
        churn_score = churn_norm * self.weights.get("activity_weight", 0.10)
        breakdown["username_churn"] = churn_score
        total += churn_score
        if churn_norm > 0.7:
            factors.append("FREQUENT_USERNAME_CHANGES")

        # Bot flag
        bot_score = 0.15 if metrics.is_bot else 0.0
        breakdown["bot_flag"] = bot_score
        total += bot_score
        if metrics.is_bot:
            factors.append("BOT_ACCOUNT")
            total *= self.weights.get("bot_multiplier", 1.5)

        # Account age
        if metrics.account_age_days is not None:
            age_norm = max(0.0, 1.0 - (metrics.account_age_days / 90.0))
            age_score = age_norm * 0.1
            breakdown["account_age"] = age_score
            total += age_score
            if age_norm > 0.7:
                factors.append("NEW_ACCOUNT")

        return min(total, 1.0), list(set(factors)), breakdown

    def _compute_z_scores(self, metrics: UserMetrics) -> Dict[str, float]:
        cohort = "bot" if metrics.is_bot else "human"
        baseline = self.baseline_stats[cohort]
        z_scores = {}
        for field in ["total_messages", "groups_count", "usernames_history", "account_age_days", "avg_messages_per_day"]:
            val = getattr(metrics, field, None)
            if val is not None and f"{field}_mean" in baseline:
                mean = baseline[f"{field}_mean"]
                std = baseline.get(f"{field}_std", 1.0)
                if std > 0:
                    z = (val - mean) / std
                else:
                    z = 0.0
                z_scores[field] = z
        return z_scores

    def _anomaly_score(self, z_scores: Dict[str, float]) -> Tuple[float, Optional[str]]:
        if not z_scores:
            return 0.0, None
        # Average absolute z-score normalized to 0-1
        abs_z = [abs(z) for z in z_scores.values()]
        avg_abs = sum(abs_z) / len(abs_z)
        score = min(avg_abs / 3.0, 1.0)  # z > 3 is extreme
        explanation = None
        if score > 0.5:
            extreme_fields = [f for f,z in z_scores.items() if abs(z) > 2.5]
            if extreme_fields:
                explanation = f"Extreme deviation in: {', '.join(extreme_fields)}"
        return score, explanation

    def _compute_confidence(self, attributions: List[SourceAttribution]) -> float:
        if not attributions:
            return 0.5
        total_weight = sum(a.confidence for a in attributions)
        avg_conf = total_weight / len(attributions)
        # More sources increase confidence
        source_bonus = min(len(attributions) * 0.05, 0.2)
        return min(avg_conf + source_bonus, 1.0)

    def _graph_propagation_estimate(self, metrics: UserMetrics) -> Optional[float]:
        # Placeholder: simulate group influence risk
        if metrics.groups_count > 50:
            return 0.2 + (min(metrics.groups_count, 200) / 200) * 0.3
        return 0.0

# ============================================================================
# Transport Abstraction (with fingerprinting, OpenAPI detection)
# ============================================================================

class BaseTransport(ABC):
    @abstractmethod
    async def request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        pass
    @abstractmethod
    async def close(self):
        pass
    @abstractmethod
    async def detect_openapi(self) -> Optional[Dict[str, Any]]:
        pass

class HttpTransport(BaseTransport):
    def __init__(self, config: WolfStatConfig):
        self.config = config
        self._client: Optional[httpx.AsyncClient] = None
        self._circuit = CircuitBreaker("api", config.circuit_breaker)
        self._rate_limiter = RateLimiter(config.rate_limit)
        self._init_lock = asyncio.Lock()
        self._metrics = MetricsCollector()
        self._fingerprint = self._generate_fingerprint()

    def _generate_fingerprint(self) -> str:
        """Create a unique request fingerprint for tracking."""
        return hashlib.sha256(f"{__version__}{time.time()}".encode()).hexdigest()[:16]

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            async with self._init_lock:
                if self._client is None:
                    self._client = httpx.AsyncClient(
                        headers={
                            "Authorization": f"Bearer {self.config.api_key}",
                            "User-Agent": f"WolfStat/{__version__}",
                            "X-Request-Fingerprint": self._fingerprint,
                        },
                        timeout=httpx.Timeout(self.config.timeout),
                        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
                    )
        return self._client

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None

    async def detect_openapi(self) -> Optional[Dict[str, Any]]:
        """Attempt to fetch OpenAPI spec from common paths."""
        spec_paths = ["/openapi.json", "/swagger.json", "/api-docs", "/v2/api-docs"]
        client = await self._get_client()
        for path in spec_paths:
            try:
                url = urljoin(self.config.api_url, path)
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    if "openapi" in data or "swagger" in data:
                        logger.info(f"OpenAPI spec found at {path}")
                        return data
            except:
                continue
        return None

    async def request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        trace_id = hashlib.sha256(os.urandom(16)).hexdigest()[:8]
        url = f"{self.config.api_url.rstrip('/')}/{endpoint.lstrip('/')}"
        start_time = time.time()
        async def _do_request():
            await self._rate_limiter.acquire()
            client = await self._get_client()
            policy = self.config.retry_policy
            last_exc = None
            for attempt in range(policy.max_retries + 1):
                try:
                    response = await client.request(method, url, **kwargs)
                    elapsed = time.time() - start_time
                    await self._metrics.observe("request_latency", elapsed, tags={"endpoint": endpoint})
                    await self._metrics.increment("requests_total", tags={"status": str(response.status_code)})
                    if response.status_code == 200:
                        data = response.json()
                        # Normalize response structure
                        return self._normalize_response(data)
                    if response.status_code in policy.retry_on_status:
                        if attempt == policy.max_retries:
                            break
                        delay = min(policy.base_delay * (policy.exponential_base ** attempt), policy.max_delay)
                        await asyncio.sleep(delay)
                        continue
                    response.raise_for_status()
                except (httpx.TimeoutException, httpx.NetworkError) as e:
                    last_exc = e
                    await self._metrics.increment("request.errors", tags={"type": "network"})
                    if attempt == policy.max_retries:
                        break
                    delay = min(policy.base_delay * (2 ** attempt), policy.max_delay)
                    await asyncio.sleep(delay)
                except Exception as e:
                    raise TransportError(f"Request failed: {e}") from e
            if last_exc:
                raise TransportError(f"Max retries exceeded for {url}") from last_exc
            raise TransportError(f"Unhandled transport error for {url}")
        return await self._circuit.call(_do_request())

    def _normalize_response(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Ensure response has 'data' key for consistency."""
        if "data" not in data:
            # Wrap
            return {"data": data}
        return data

class MockTransport(BaseTransport):
    def __init__(self, config: WolfStatConfig):
        self.config = config
    async def request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        await asyncio.sleep(0.01)
        # Delegate to mock connectors logic but we return a placeholder
        return {"data": {"mock": True, "endpoint": endpoint}}
    async def close(self):
        pass
    async def detect_openapi(self) -> Optional[Dict[str, Any]]:
        return None

# ============================================================================
# Main Scan Pipeline (Multi-Source Integration)
# ============================================================================

class MultiSourceScanPipeline:
    def __init__(self, transport: BaseTransport, config: WolfStatConfig):
        self.transport = transport
        self.config = config
        self.registry = ConnectorRegistry(config)
        self.discovery_engine = AdvancedDiscoveryEngine(transport, config)
        self.correlation_engine = CorrelationEngine(config, self.registry)
        self._worker_pool = WorkerPool(max_workers=10)
        self._metrics = MetricsCollector()

    async def execute(self, target: str) -> Tuple[UserMetrics, List[SourceAttribution], Dict[str, Any]]:
        clean_target = target.lstrip('@')
        logger.info(f"Starting multi-source scan for {clean_target}")

        # Phase 1: Discovery from all connectors
        discovery_tasks = []
        for connector in self.registry.get_all():
            discovery_tasks.append(self._discover_from_connector(connector, clean_target))

        connector_results = await asyncio.gather(*discovery_tasks, return_exceptions=True)

        # Flatten results
        all_discoveries: List[Tuple[str, Dict[str, Any], float, str]] = []
        for result in connector_results:
            if isinstance(result, Exception):
                logger.error(f"Connector discovery error: {result}")
                continue
            if result:
                all_discoveries.extend(result)

        # Phase 2: Advanced endpoint discovery (if enabled)
        if self.config.discovery.max_endpoints > 0:
            base_endpoints = [ep for ep, _, _, _ in all_discoveries if ep]
            advanced_results = await self.discovery_engine.discover_endpoints(clean_target, base_endpoints)
            all_discoveries.extend(advanced_results)

        # Deduplicate by endpoint
        unique = {}
        for ep, data, conf, src in all_discoveries:
            if ep not in unique or conf > unique[ep][2]:
                unique[ep] = (ep, data, conf, src)
        all_discoveries = list(unique.values())

        logger.info(f"Discovered {len(all_discoveries)} data points from {len(set(src for _,_,_,src in all_discoveries))} sources")

        # Phase 3: Correlation and entity resolution
        metrics, attributions = self.correlation_engine.merge_entity_data(clean_target, all_discoveries)

        # Phase 4: Build timeline of activity
        timeline = self._build_timeline(all_discoveries)

        meta = {
            "discovery_count": len(all_discoveries),
            "sources": list(set(src for _,_,_,src in all_discoveries)),
            "connectors_used": [c.name for c in self.registry.get_all()],
            "safe_mode": self.config.safe_mode.enabled,
        }

        await self._metrics.increment("scans.completed")
        await self._metrics.gauge("scan.sources_count", len(meta["sources"]))

        return metrics, attributions, {"meta": meta, "timeline": timeline}

    async def _discover_from_connector(self, connector: BaseConnector, target: str) -> List[Tuple[str, Dict[str, Any], float, str]]:
        try:
            results = await connector.discover(target)
            # Add connector name to each result
            return [(ep, data, conf, connector.name) for ep, data, conf in results]
        except Exception as e:
            logger.error(f"Connector {connector.name} failed: {e}")
            return []

    def _build_timeline(self, discoveries: List[Tuple[str, Dict[str, Any], float, str]]) -> List[Dict[str, Any]]:
        """Extract temporal events from responses."""
        timeline = []
        for ep, data, conf, src in discoveries:
            inner = data.get("data", data)
            if isinstance(inner, dict):
                # Look for date fields
                for date_field in ["registration_date", "created_at", "last_active", "timestamp"]:
                    if date_field in inner:
                        timeline.append({
                            "source": src,
                            "event_type": date_field,
                            "value": inner[date_field],
                            "confidence": conf,
                        })
        return timeline

# ============================================================================
# WolfStat Client (Public Interface)
# ============================================================================

class WolfStatClient:
    def __init__(self, config: Optional[WolfStatConfig] = None):
        self.config = config or WolfStatConfig.from_env()
        if self.config.demo_mode:
            self._transport: BaseTransport = MockTransport(self.config)
        else:
            self._transport = HttpTransport(self.config)
        self._cache = MultiKeyCache(self.config.cache)
        self._risk_engine = EnhancedRiskEngine(self.config.risk_weights)
        self._vault = Vault(self.config)
        self._closed = False
        self._event_bus = EventBus()
        self._metrics = MetricsCollector()
        self._pipeline = MultiSourceScanPipeline(self._transport, self.config)
        self._worker_pool = WorkerPool(max_workers=10)
        asyncio.create_task(self._worker_pool.start())

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def close(self):
        if not self._closed:
            await self._worker_pool.stop()
            await self._transport.close()
            self._closed = True
            # Export metrics if configured
            if self.config.observability.get("metrics_export_webhook"):
                await self._metrics.export(self.config.observability["metrics_export_webhook"])

    async def scan(self, target: Union[str, int]) -> RiskReport:
        if self._closed:
            raise WolfStatError("Client is closed")
        clean_target = str(target).lstrip('@')
        cache_key = ("scan", clean_target, str(int(time.time() // 300)))  # 5-min bucket
        cached = await self._cache.get(*cache_key)
        if cached:
            await self._metrics.increment("cache.hits")
            return cached
        await self._metrics.increment("cache.misses")

        start = time.time()
        metrics, attributions, extras = await self._pipeline.execute(clean_target)
        evaluation = self._risk_engine.evaluate(metrics, attributions)

        report = RiskReport(
            subject=metrics,
            evaluation=evaluation,
            metadata={
                "scan_id": hashlib.sha256(f"{clean_target}{time.time()}".encode()).hexdigest()[:12],
                "origin": "wolfstat",
                "sdk_version": __version__,
                "elapsed_ms": (time.time() - start) * 1000,
                **extras.get("meta", {}),
            },
            source_attributions=attributions,
            timeline=extras.get("timeline", []),
        )
        await self._cache.set(report, *cache_key)
        await self._event_bus.publish("scan.completed", {"target": clean_target, "risk": evaluation.risk_score})
        return report

    async def batch_scan(self, targets: List[Union[str, int]], concurrency: int = 5) -> List[RiskReport]:
        semaphore = asyncio.Semaphore(concurrency)
        results = [None] * len(targets)

        async def _scan_one(idx, t):
            async with semaphore:
                try:
                    results[idx] = await self.scan(t)
                except Exception as e:
                    logger.error(f"Batch scan failed for {t}: {e}")

        await asyncio.gather(*[_scan_one(i, t) for i, t in enumerate(targets)], return_exceptions=True)
        return [r for r in results if r is not None]

    def seal_report(self, report: RiskReport) -> str:
        return self._vault.seal(report.model_dump_json())

    def unseal_report(self, sealed: str) -> RiskReport:
        data = json.loads(self._vault.unseal(sealed))
        return RiskReport.model_validate(data)

    async def health(self) -> Dict[str, Any]:
        openapi_spec = await self._transport.detect_openapi() if not self.config.demo_mode else None
        return {
            "api_url": self.config.api_url,
            "demo_mode": self.config.demo_mode,
            "safe_mode": self.config.safe_mode.enabled,
            "cache_stats": self._cache.stats,
            "closed": self._closed,
            "metrics": await self._metrics.snapshot(),
            "worker_pool": self._worker_pool.stats,
            "openapi_detected": openapi_spec is not None,
        }

# ============================================================================
# Enhanced Output Formatter with Multi-Source Breakdown
# ============================================================================

class OutputFormatter:
    @staticmethod
    def colorize(text: str, color: str) -> str:
        colors = {
            "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
            "blue": "\033[94m", "magenta": "\033[95m", "cyan": "\033[96m",
            "white": "\033[97m", "reset": "\033[0m",
        }
        if sys.stdout.isatty():
            return f"{colors.get(color, '')}{text}{colors['reset']}"
        return text

    @staticmethod
    def format_report(report: RiskReport, use_color: bool = True) -> str:
        c = lambda t, col: OutputFormatter.colorize(t, col) if use_color else t
        lines = []
        lines.append("=" * 70)
        lines.append(c("WOLFSTAT MULTI-SOURCE INTELLIGENCE REPORT", "cyan"))
        lines.append(f"UUID: {report.report_uuid}")
        lines.append(f"Target: {report.subject.username or report.subject.id} (ID: {report.subject.id})")
        lines.append(f"Bot: {report.subject.is_bot}")
        lines.append("-" * 50)
        lines.append(f"Risk Score: {c(str(report.evaluation.risk_score), 'yellow')}/100")
        threat_color = "red" if report.evaluation.threat_level == "CRITICAL" else "yellow"
        lines.append(f"Threat Level: {c(report.evaluation.threat_level, threat_color)}")
        lines.append(f"Confidence: {report.evaluation.confidence:.2f}")
        lines.append(f"Anomalies Detected: {report.evaluation.anomalies_detected}")
        if report.evaluation.anomaly_explanation:
            lines.append(f"  -> {report.evaluation.anomaly_explanation}")
        if report.evaluation.contributing_factors:
            lines.append("Contributing Factors: " + ", ".join(report.evaluation.contributing_factors))
        lines.append("-" * 50)
        lines.append("Multi-Source Attribution:")
        for attr in report.source_attributions:
            lines.append(f"  [{attr.source_name}] confidence={attr.confidence:.2f} fields: {', '.join(attr.provided_fields)}")
        lines.append("-" * 50)
        lines.append("Metrics Summary:")
        lines.append(f"  Total Messages: {report.subject.total_messages}")
        lines.append(f"  Groups: {report.subject.groups_count}")
        lines.append(f"  Username Changes: {report.subject.usernames_history}")
        if report.subject.account_age_days is not None:
            lines.append(f"  Account Age: {report.subject.account_age_days} days")
        if report.subject.avg_messages_per_day is not None:
            lines.append(f"  Avg Msg/Day: {report.subject.avg_messages_per_day:.1f}")
        if report.subject.registration_date:
            lines.append(f"  Registered: {report.subject.registration_date[:10]}")
        lines.append("-" * 50)
        if report.evaluation.z_scores:
            lines.append("Anomaly Z-Scores:")
            for field, z in report.evaluation.z_scores.items():
                color = "yellow" if abs(z) > 2 else "white"
                lines.append(f"  {field}: {c(f'{z:+.2f}', color)}")
        lines.append("=" * 70)
        lines.append(c("Developed by Wolf White | Telegram: @j49_c", "green"))
        return "\n".join(lines)

# ============================================================================
# CLI & Entry Points
# ============================================================================

class InteractiveShell:
    def __init__(self, client: WolfStatClient):
        self.client = client
        self.running = False

    async def run(self):
        self.running = True
        print(OutputFormatter.colorize("WolfStat Interactive Shell (Multi-Source). Type 'help'.", "green"))
        while self.running:
            try:
                cmd = input("wolf> ").strip()
                if not cmd:
                    continue
                await self._handle_command(cmd)
            except KeyboardInterrupt:
                print("\nUse 'exit' to quit.")
            except EOFError:
                break

    async def _handle_command(self, cmd_line: str):
        parts = cmd_line.split()
        if not parts:
            return
        cmd = parts[0].lower()
        args = parts[1:]
        if cmd in ("exit", "quit"):
            self.running = False
        elif cmd == "help":
            print("scan <user_id>  - Multi-source analysis\nbatch <id1> ... - Batch scan\nhealth - status\nexit - quit")
        elif cmd == "scan":
            if not args:
                print("Usage: scan <user_id or @username>")
                return
            try:
                report = await self.client.scan(args[0])
                print(OutputFormatter.format_report(report))
            except Exception as e:
                print(f"Error: {e}")
        elif cmd == "batch":
            if not args:
                print("Usage: batch <id1> <id2> ...")
                return
            try:
                reports = await self.client.batch_scan(args)
                for r in reports:
                    print(OutputFormatter.format_report(r))
                    print()
            except Exception as e:
                print(f"Error: {e}")
        elif cmd == "health":
            health = await self.client.health()
            print(json.dumps(health, indent=2))
        else:
            print(f"Unknown command: {cmd}")

def parse_args():
    import argparse
    parser = argparse.ArgumentParser(description="WolfStat Multi-Source Intelligence CLI")
    parser.add_argument("--version", action="version", version=f"WolfStat {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=False)
    scan_parser = subparsers.add_parser("scan", help="Scan a single user")
    scan_parser.add_argument("target", help="User ID or @username")
    batch_parser = subparsers.add_parser("batch", help="Batch scan multiple users")
    batch_parser.add_argument("targets", nargs="+", help="List of user IDs")
    batch_parser.add_argument("--concurrency", type=int, default=5, help="Max concurrent scans")
    subparsers.add_parser("shell", help="Start interactive shell")
    subparsers.add_parser("health", help="Check API health")
    return parser.parse_args()

async def run_cli():
    args = parse_args()
    try:
        config = WolfStatConfig.from_env()
    except ConfigurationError as e:
        print(f"Configuration error: {e}")
        sys.exit(1)
    async with WolfStatClient(config) as client:
        if args.command == "scan":
            report = await client.scan(args.target)
            print(OutputFormatter.format_report(report))
        elif args.command == "batch":
            reports = await client.batch_scan(args.targets, concurrency=args.concurrency)
            for r in reports:
                print(OutputFormatter.format_report(r))
                print()
        elif args.command == "shell":
            shell = InteractiveShell(client)
            await shell.run()
        elif args.command == "health":
            health = await client.health()
            print(json.dumps(health, indent=2))
        else:
            print("Usage: wolfstat [scan|batch|shell|health]")
            sys.exit(0)

def main():
    asyncio.run(run_cli())

if __name__ == "__main__":
    main()
