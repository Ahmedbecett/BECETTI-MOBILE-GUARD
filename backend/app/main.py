"""BECETTI MOBILE GUARD — Threat Intelligence backend (Phase 7).

FastAPI + SQLAlchemy (PostgreSQL in production via DATABASE_URL, SQLite for
local/dev/tests). The Android app downloads only *verified* entries from
GET /v1/threat-intel. User reports are stored as PENDING and can never
become active indicators without an admin verifying them here — that is a
hard product rule, not a detail.

Privacy rules enforced server-side too:
  * report previews are truncated and digit-scrubbed (card-shaped runs),
  * the server never asks for or stores banking passwords/PINs/OTPs,
  * /v1/analyze/* is an opt-in advisory mirror; the on-device Android
    engine remains authoritative and default.
"""

import os
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Boolean, Column, DateTime, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from collections import defaultdict, deque

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./becetti_guard.db")
ADMIN_KEYS = {k.strip() for k in os.environ.get("ADMIN_API_KEYS", "").split(",") if k.strip()}
FEED_KEY = os.environ.get("FEED_API_KEY", "").strip()

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ThreatDomain(Base):
    __tablename__ = "threat_domains"
    id = Column(Integer, primary_key=True)
    domain = Column(String(255), unique=True, index=True, nullable=False)
    category = Column(String(64), default="phishing")
    verified = Column(Boolean, default=False, index=True)
    source = Column(String(128), default="admin")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ThreatPackage(Base):
    __tablename__ = "threat_packages"
    id = Column(Integer, primary_key=True)
    package_name = Column(String(255), unique=True, index=True, nullable=False)
    verified = Column(Boolean, default=False, index=True)
    source = Column(String(128), default="admin")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class UserReport(Base):
    __tablename__ = "user_reports"
    id = Column(Integer, primary_key=True)
    report_type = Column(String(32), index=True)  # sms | url | app
    preview = Column(String(500))
    reporter_note = Column(String(500), default="")
    status = Column(String(32), default="pending", index=True)  # pending|verified|rejected
    created_at = Column(DateTime(timezone=True), default=utcnow)


Base.metadata.create_all(bind=engine)

app = FastAPI(title="BECETTI MOBILE GUARD — Threat Intelligence", version="1.0.0")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "0"
    if request.url.path.startswith("/v1/admin"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Simple in-memory rate limit for public report submissions (10/min/IP).
_report_hits: dict[str, deque] = defaultdict(deque)


def _rate_limited(key: str, limit: int = 10, window_seconds: int = 60) -> bool:
    now = datetime.now(timezone.utc).timestamp()
    hits = _report_hits[key]
    while hits and hits[0] < now - window_seconds:
        hits.popleft()
    if len(hits) >= limit:
        return True
    hits.append(now)
    return False


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_admin(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    if not ADMIN_KEYS or x_api_key not in ADMIN_KEYS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="admin key required")
    return "admin"


def scrub_preview(text: str, limit: int = 500) -> str:
    """Truncate + scrub digit runs so card/phone-shaped data is not stored."""
    scrubbed = re.sub(r"\d{6,}", "[•••]", text or "")
    return scrubbed[:limit]


# ------------------------------------------------------------------ schemas
class DomainIn(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    category: str = "phishing"
    verified: bool = False
    source: str = "admin"


class PackageIn(BaseModel):
    package_name: str = Field(min_length=3, max_length=255, alias="packageName")
    verified: bool = False
    source: str = "admin"

    class Config:
        populate_by_name = True


class ReportIn(BaseModel):
    type: str = Field(pattern="^(sms|url|app)$")
    content_preview: str = Field(default="", max_length=2000)
    reporter_note: str = Field(default="", max_length=500)


class ReportDecision(BaseModel):
    status: str = Field(pattern="^(verified|rejected)$")


class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


# ------------------------------------------------------------------ endpoints
@app.get("/health")
def health():
    return {"status": "ok", "service": "becetti-guard-threat-intel", "version": "1.0.0"}


@app.get("/v1/threat-intel")
def threat_intel(
    db: Session = Depends(get_db),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    """Feed consumed by the Android app. VERIFIED entries only."""
    if FEED_KEY and x_api_key != FEED_KEY and x_api_key not in ADMIN_KEYS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="feed key required")
    domains = db.query(ThreatDomain).filter(ThreatDomain.verified.is_(True)).all()
    packages = db.query(ThreatPackage).filter(ThreatPackage.verified.is_(True)).all()
    return {
        "domains": [
            {"domain": d.domain, "category": d.category, "verified": d.verified, "source": d.source}
            for d in domains
        ],
        "packages": [
            {"packageName": p.package_name, "verified": p.verified, "source": p.source}
            for p in packages
        ],
    }


@app.post("/v1/reports", status_code=status.HTTP_201_CREATED)
def submit_report(payload: ReportIn, request: Request, db: Session = Depends(get_db)):
    """User report -> always PENDING. Never auto-promoted to an indicator."""
    client_ip = request.client.host if request.client else "unknown"
    if _rate_limited(client_ip):
        raise HTTPException(status_code=429, detail="too many reports, slow down")
    report = UserReport(
        report_type=payload.type,
        preview=scrub_preview(payload.content_preview),
        reporter_note=scrub_preview(payload.reporter_note, 500),
        status="pending",
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return {"id": report.id, "status": report.status}


def host_of(text: str) -> str | None:
    candidate = text if "//" in text else "https://" + text
    try:
        host = urlparse(candidate).hostname
    except ValueError:
        return None
    return host.lower() if host else None


# ------------------------------------------------------------------ admin API
@app.get("/v1/admin/stats")
def admin_stats(db: Session = Depends(get_db), _: str = Depends(require_admin)):
    return {
        "domains_total": db.query(ThreatDomain).count(),
        "domains_verified": db.query(ThreatDomain).filter(ThreatDomain.verified.is_(True)).count(),
        "packages_verified": db.query(ThreatPackage).filter(ThreatPackage.verified.is_(True)).count(),
        "reports_pending": db.query(UserReport).filter(UserReport.status == "pending").count(),
        "reports_verified": db.query(UserReport).filter(UserReport.status == "verified").count(),
    }


@app.post("/v1/admin/domains", status_code=status.HTTP_201_CREATED)
def upsert_domain(payload: DomainIn, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    domain = payload.domain.lower().strip().removeprefix("www.")
    row = db.query(ThreatDomain).filter(ThreatDomain.domain == domain).one_or_none()
    if row is None:
        row = ThreatDomain(domain=domain)
        db.add(row)
    row.category = payload.category
    row.verified = payload.verified
    row.source = payload.source
    row.updated_at = utcnow()
    db.commit()
    db.refresh(row)
    return {"domain": row.domain, "verified": row.verified, "category": row.category, "source": row.source}


@app.post("/v1/admin/packages", status_code=status.HTTP_201_CREATED)
def upsert_package(payload: PackageIn, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    row = db.query(ThreatPackage).filter(ThreatPackage.package_name == payload.package_name).one_or_none()
    if row is None:
        row = ThreatPackage(package_name=payload.package_name)
        db.add(row)
    row.verified = payload.verified
    row.source = payload.source
    row.updated_at = utcnow()
    db.commit()
    db.refresh(row)
    return {"packageName": row.package_name, "verified": row.verified, "source": row.source}


@app.get("/v1/admin/reports")
def list_reports(db: Session = Depends(get_db), _: str = Depends(require_admin)):
    rows = db.query(UserReport).order_by(UserReport.created_at.desc()).limit(200).all()
    return [
        {
            "id": r.id, "type": r.report_type, "preview": r.preview,
            "reporter_note": r.reporter_note, "status": r.status,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@app.patch("/v1/admin/reports/{report_id}")
def decide_report(report_id: int, payload: ReportDecision, db: Session = Depends(get_db), _: str = Depends(require_admin)):
    report = db.get(UserReport, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="report not found")
    report.status = payload.status
    created_domain = None
    if payload.status == "verified" and report.report_type == "url" and report.preview:
        host = host_of(report.preview)
        if host:
            existing = db.query(ThreatDomain).filter(ThreatDomain.domain == host).one_or_none()
            if existing is None:
                db.add(ThreatDomain(domain=host, category="phishing", verified=True, source=f"report#{report.id}"))
            else:
                existing.verified = True
                existing.source = f"report#{report.id}"
            created_domain = host
    db.commit()
    return {"id": report.id, "status": report.status, "created_domain": created_domain}


# ------------------------------------------------- advisory analysis (opt-in)
def _normalize(text: str) -> str:
    text = text.lower()
    for src, dst in [("إ", "ا"), ("أ", "ا"), ("آ", "ا"), ("ة", "ه"), ("ى", "ي")]:
        text = text.replace(src, dst)
    decomposed = unicodedata.normalize("NFD", text)
    return re.sub(r"\s+", " ", "".join(c for c in decomposed if unicodedata.category(c) != "Mn")).strip()


_OFFICIAL_SUFFIXES = ("poste.dz", "algerieposte.dz")
_BRANDS = ("baridimob", "baridiweb", "edahabia", "algerieposte", "algerie poste", "بريدي موب", "الذهبيه")


def analyze_text(text: str) -> dict:
    """Advisory mirror of the on-device rules. The Android engine is authoritative."""
    normalized = _normalize(text)
    signals: list[str] = []
    score = 0

    credential = any(p in normalized for p in (
        "code de verification", "code otp", "votre code", "verification code", "your otp",
        "mot de passe", "رمز التحقق", "كود التحقق", "ابعت الكود", "ابعتلي الكود", "كلمه السر"))
    legitimate_warning = any(p in normalized for p in (
        "ne partagez jamais", "do not share", "never share", "لا تشارك"))
    brand = any(b in normalized for b in _BRANDS) or "ccp" in normalized
    suspension = any(p in normalized for p in (
        "carte bloquee", "carte suspendue", "will be blocked", "بطاقتك محظوره", "تحبست", "t7abset"))
    urgency = any(p in normalized for p in ("urgent", "dans les 24 heures", "عاجل", "فورا"))

    if credential:
        score += 8 if legitimate_warning else 30
        signals.append("credential_request")
    if legitimate_warning:
        score -= 18
        signals.append("legitimate_warning")
    if brand:
        score += 15
        signals.append("banking_brand")
    if suspension:
        score += 25
        signals.append("card_suspension")
    if urgency:
        score += 12
        signals.append("urgency")

    urls = re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+|\b[a-z0-9-]+\.[a-z]{2,}(?:/[^\s<>\"']*)?", text)
    for url in urls:
        host = host_of(url) or ""
        if host.endswith(_OFFICIAL_SUFFIXES):
            signals.append("official_domain_link")
            score -= 20
        elif any(b.replace(" ", "") in host for b in _BRANDS):
            score += 40
            signals.append("brand_impersonation_domain")
    if urls:
        score += 5
        signals.append("contains_link")

    if brand and credential and not legitimate_warning:
        score += 25
        signals.append("banking_credential_combo")

    score = max(0, min(100, score))
    level = ("CRITICAL" if score >= 85 else "HIGH" if score >= 65 else
             "MEDIUM" if score >= 40 else "LOW" if score >= 20 else "SAFE")
    return {"score": score, "level": level, "signals": signals, "urls": urls,
            "note": "Advisory server mirror. On-device analysis is authoritative and default."}


@app.post("/v1/analyze/sms")
def analyze_sms(payload: AnalyzeIn):
    return analyze_text(payload.text)


@app.post("/v1/analyze/url")
def analyze_url(payload: AnalyzeIn):
    return analyze_text(payload.text)


# ------------------------------------------------------------------ admin UI
ADMIN_HTML = """<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><title>BECETTI GUARD — Admin</title>
<style>body{font-family:system-ui;background:#04152E;color:#EAF6FF;margin:2rem}
.card{background:#0A2A52;border-radius:12px;padding:1rem;margin:1rem 0}input,button{padding:.5rem;border-radius:8px}
button{background:#19B8FF;border:0;font-weight:700;cursor:pointer}code{color:#35D435}</style></head>
<body><h1>🛡️ BECETTI MOBILE GUARD — Admin</h1>
<div class="card"><label>Admin API key <input id="key" type="password" size="40"></label>
<button onclick="load()">Charger</button><pre id="out"></pre></div>
<div class="card"><h3>Rapports en attente (validation humaine obligatoire)</h3><div id="reports"></div></div>
<script>
async function api(p,m,b){const r=await fetch(p,{method:m||'GET',headers:{'X-API-Key':document.getElementById('key').value,'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});return r.json()}
async function load(){document.getElementById('out').textContent=JSON.stringify(await api('/v1/admin/stats'),null,2);
 const reps=await api('/v1/admin/reports');document.getElementById('reports').innerHTML=reps.map(r=>
 `<p>#${r.id} <code>${r.status}</code> ${r.type} — ${r.preview||''}
  <button onclick="decide(${r.id},'verified')">Vérifier</button>
  <button onclick="decide(${r.id},'rejected')">Rejeter</button></p>`).join('')||'Aucun rapport';}
async function decide(id,s){await api('/v1/admin/reports/'+id,'PATCH',{status:s});load();}
</script></body></html>"""


@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    return ADMIN_HTML
