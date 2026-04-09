"""
API Routes
"""
from fastapi import APIRouter, UploadFile, File, HTTPException, Query
from typing import Optional, List
from datetime import datetime

from ..detection.log_parser import LogParser
from ..detection import DetectionPipeline
from ..logs import LogService
from ..alerts import AlertService
from ..soc_assistant import SOCAssistantService
from ..models.schemas import (
    UploadLogsRequest,
    AnalysisResult,
    AgentIngestRequest,
    SOCExplanationRequest,
    SOCExplanationResponse,
    AlertSchema,
    DashboardStats,
    RecentAlert,
    LogEntry,
)

router = APIRouter()

# Initialize services
log_service = LogService()
alert_service = AlertService()
detection_pipeline = DetectionPipeline()
soc_assistant = SOCAssistantService()


def _analyze_logs(logs) -> AnalysisResult:
    """Run shared detection pipeline for manual and agent ingestion."""
    if not logs:
        raise HTTPException(status_code=400, detail="No valid logs found in payload")

    log_service.store_logs(logs)
    detected_alerts = detection_pipeline.process_batch(logs)
    for alert in detected_alerts:
        alert_service.store_alert(alert)

    alert_schemas = [
        AlertSchema(
            alert_id=alert.alert_id,
            attack_type=alert.attack_type.value,
            severity_level=alert.severity_level.value,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            timestamp=alert.timestamp or datetime.utcnow(),
            description=alert.description,
            recommended_action=alert.recommended_action,
            affected_username=alert.affected_username,
            detection_engine=alert.detection_engine,
            confidence_score=alert.confidence_score,
        )
        for alert in detected_alerts
    ]

    return AnalysisResult(
        logs_processed=len(logs),
        alerts_generated=len(detected_alerts),
        alerts=alert_schemas,
        statistics=detection_pipeline.get_statistics(),
    )


@router.post("/upload-logs", response_model=AnalysisResult)
async def upload_logs(request: UploadLogsRequest):
    """
    Upload and analyze security logs
    Supported formats: csv, json, txt
    """
    if request.file_format.lower() == "csv":
        logs = LogParser.parse_csv(request.file_content)
    elif request.file_format.lower() == "json":
        logs = LogParser.parse_json(request.file_content)
    elif request.file_format.lower() == "txt":
        logs = LogParser.parse_text(request.file_content)
    else:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format: {request.file_format}",
        )

    return _analyze_logs(logs)


@router.post("/analyze-logs", response_model=AnalysisResult)
async def analyze_logs(request: UploadLogsRequest):
    """Alias endpoint for analysis to mimic enterprise SIEM APIs."""
    return await upload_logs(request)


@router.post("/ingest-agent", response_model=AnalysisResult)
async def ingest_agent_logs(request: AgentIngestRequest):
    """Agent ingestion endpoint using the same detection pipeline."""
    logs = [LogParser._dict_to_log(item) for item in request.logs]
    valid_logs = [log for log in logs if log is not None]
    return _analyze_logs(valid_logs)


@router.get("/alerts", response_model=List[AlertSchema])
async def get_alerts(
    limit: Optional[int] = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = None,
    attack_type: Optional[str] = None,
    source_ip: Optional[str] = None,
):
    """Get alerts with filtering"""
    alerts = alert_service.get_alerts(
        limit=limit,
        offset=offset,
        severity=severity,
        attack_type=attack_type,
        source_ip=source_ip
    )
    
    return [
        AlertSchema(
            alert_id=alert.alert_id,
            attack_type=alert.attack_type.value,
            severity_level=alert.severity_level.value,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            timestamp=alert.timestamp or datetime.utcnow(),
            description=alert.description,
            recommended_action=alert.recommended_action,
            affected_username=alert.affected_username,
            detection_engine=alert.detection_engine,
            confidence_score=alert.confidence_score,
        )
        for alert in alerts
    ]


@router.get("/logs", response_model=List[LogEntry])
async def get_logs(
    limit: Optional[int] = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
):
    """Get security logs with filtering"""
    logs = log_service.get_logs(
        limit=limit,
        offset=offset,
        source_ip=source_ip,
        username=username
    )
    
    return [
        LogEntry(
            timestamp=log.timestamp,
            source_ip=log.source_ip,
            destination_ip=log.destination_ip,
            username=log.username,
            event_type=log.event_type,
            port=log.port,
            status=log.status,
            request=log.request,
            response_code=log.response_code,
            user_agent=log.user_agent,
            method=log.method,
            action=log.action,
            raw_log=log.raw_log,
        )
        for log in logs
    ]


@router.get("/dashboard/stats", response_model=DashboardStats)
async def get_dashboard_stats():
    """Get dashboard statistics"""
    stats = alert_service.get_statistics()
    top_attackers = alert_service.get_top_attackers(10)
    
    # Count by severity
    severity_counts = stats['by_severity']
    
    return DashboardStats(
        total_logs=log_service.get_logs_count(),
        total_alerts=stats['total'],
        critical_alerts=severity_counts.get('Critical', 0),
        high_alerts=severity_counts.get('High', 0),
        medium_alerts=severity_counts.get('Medium', 0),
        low_alerts=severity_counts.get('Low', 0),
        top_attack_types=[
            {'type': k, 'count': v}
            for k, v in sorted(
                stats['by_attack_type'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
        ],
        top_attacker_ips=top_attackers,
        alerts_by_hour=[
            {'hour': k, 'count': v}
            for k, v in sorted(stats['by_hour'].items())
        ]
    )


@router.get("/recent-alerts", response_model=List[RecentAlert])
async def get_recent_alerts(hours: int = Query(24, ge=1, le=720)):
    """Get recent alerts"""
    alerts = alert_service.get_recent_alerts(hours=hours, limit=20)
    
    return [
        RecentAlert(
            alert_id=alert.alert_id,
            attack_type=alert.attack_type.value,
            severity_level=alert.severity_level.value,
            source_ip=alert.source_ip,
            timestamp=alert.timestamp or datetime.utcnow(),
            description=alert.description,
        )
        for alert in alerts
    ]


@router.get("/alerts/critical")
async def get_critical_alerts():
    """Get critical severity alerts"""
    alerts = alert_service.get_critical_alerts()
    
    return [
        AlertSchema(
            alert_id=alert.alert_id,
            attack_type=alert.attack_type.value,
            severity_level=alert.severity_level.value,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            timestamp=alert.timestamp or datetime.utcnow(),
            description=alert.description,
            recommended_action=alert.recommended_action,
            affected_username=alert.affected_username,
            detection_engine=alert.detection_engine,
            confidence_score=alert.confidence_score,
        )
        for alert in alerts
    ]


@router.get("/search")
async def search_logs(q: str = Query(..., min_length=2)):
    """Search logs by text"""
    results = log_service.search_logs(q)
    
    return {
        'query': q,
        'results': len(results),
        'logs': [
            LogEntry(
                timestamp=log.timestamp,
                source_ip=log.source_ip,
                destination_ip=log.destination_ip,
                username=log.username,
                event_type=log.event_type,
                port=log.port,
                status=log.status,
                request=log.request,
                response_code=log.response_code,
                user_agent=log.user_agent,
                method=log.method,
                action=log.action,
                raw_log=log.raw_log,
            )
            for log in results[:100]
        ]
    }


@router.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'logs_processed': log_service.get_logs_count(),
        'alerts_generated': alert_service.get_statistics()['total'],
    }


@router.post("/soc-assistant/explain-alert", response_model=SOCExplanationResponse)
async def explain_alert(request: SOCExplanationRequest):
    """Generate AI analyst explanation and mitigation steps via Groq."""
    return soc_assistant.explain_alert(request)
