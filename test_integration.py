"""
Integration Test - Verify SIEM Platform Works
"""
import sys
from datetime import datetime
from pathlib import Path

# Add backend to path
sys.path.insert(0, str(Path(__file__).parent / "backend"))

from app.detection import DetectionPipeline
from app.detection.core import SecurityLog
from app.detection.log_parser import LogParser
from app.alerts import AlertService
from app.logs import LogService


def test_detection_pipeline():
    """Test the detection pipeline"""
    print("\n🧪 Testing Detection Pipeline...\n")
    
    pipeline = DetectionPipeline()
    alert_service = AlertService()
    log_service = LogService()
    
    # Create test logs
    test_logs = [
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="203.0.113.50",
            destination_ip="10.0.0.1",
            event_type="web_request",
            request="GET /admin' OR '1'='1",
            response_code=200,
            status="success"
        ),
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="192.168.1.101",
            destination_ip="10.0.0.2",
            username="john",
            event_type="login",
            status="failed",
            port=22
        ),
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="192.168.1.101",
            destination_ip="10.0.0.2",
            username="john",
            event_type="login",
            status="failed",
            port=22
        ),
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="192.168.1.101",
            destination_ip="10.0.0.2",
            username="john",
            event_type="login",
            status="failed",
            port=22
        ),
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="192.168.1.101",
            destination_ip="10.0.0.2",
            username="john",
            event_type="login",
            status="failed",
            port=22
        ),
        SecurityLog(
            timestamp=datetime.now(),
            source_ip="192.168.1.101",
            destination_ip="10.0.0.2",
            username="john",
            event_type="login",
            status="failed",
            port=22
        ),
    ]
    
    # Store logs
    log_service.store_logs(test_logs)
    print(f"✓ Stored {len(test_logs)} test logs")
    
    # Run detection
    alerts = pipeline.process_batch(test_logs)
    print(f"✓ Generated {len(alerts)} alerts")
    
    # Store alerts
    for alert in alerts:
        alert_service.store_alert(alert)
    
    # Print results
    if alerts:
        print("\n📊 Detected Alerts:")
        for alert in alerts:
            print(f"  • {alert.attack_type.value} ({alert.severity_level.value})")
            print(f"    Source: {alert.source_ip}")
            print(f"    Confidence: {alert.confidence_score * 100:.1f}%")
            print(f"    Engine: {alert.detection_engine}\n")
    
    # Get statistics
    stats = pipeline.get_statistics()
    print("📈 Statistics:")
    print(f"  Total Alerts: {stats['total_alerts']}")
    print(f"  Critical: {stats['critical_alerts']}")
    print(f"  High: {stats['high_alerts']}")
    
    return len(alerts) > 0


def test_log_parser():
    """Test log parsing"""
    print("\n🧪 Testing Log Parser...\n")
    
    csv_content = """timestamp,source_ip,destination_ip,username,event_type,port,status
2024-03-19 10:15:23,192.168.1.100,10.0.0.1,admin,login,22,success
2024-03-19 10:16:45,192.168.1.101,10.0.0.2,john,login,443,failed"""
    
    logs = LogParser.parse_csv(csv_content)
    print(f"✓ Parsed {len(logs)} CSV logs")
    
    json_content = """[
    {
        "timestamp": "2024-03-19 11:00:00",
        "source_ip": "192.168.1.105",
        "event_type": "login",
        "status": "success"
    }
]"""
    
    logs = LogParser.parse_json(json_content)
    print(f"✓ Parsed {len(logs)} JSON logs")
    
    return True


def test_alert_service():
    """Test alert service"""
    print("\n🧪 Testing Alert Service...\n")
    
    service = AlertService()
    
    from app.detection.core import SecurityAlert, AttackType, SeverityLevel
    
    alert = SecurityAlert(
        alert_id="TEST_001",
        attack_type=AttackType.SQL_INJECTION,
        severity_level=SeverityLevel.CRITICAL,
        source_ip="203.0.113.50",
        description="Test alert"
    )
    
    service.store_alert(alert)
    print(f"✓ Stored alert: {alert.alert_id}")
    
    retrieved = service.get_alert_by_id("TEST_001")
    assert retrieved is not None
    print(f"✓ Retrieved alert: {retrieved.alert_id}")
    
    stats = service.get_statistics()
    print(f"✓ Stats: {stats['total']} alert(s)")
    
    return True


def main():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("🛡️  AI-SIEM Platform - Integration Tests")
    print("=" * 60)
    
    tests = [
        ("Log Parser", test_log_parser),
        ("Alert Service", test_alert_service),
        ("Detection Pipeline", test_detection_pipeline),
    ]
    
    results = []
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print(f"\n❌ {name} failed: {e}")
            results.append((name, False))
    
    # Summary
    print("\n" + "=" * 60)
    print("📋 Test Summary")
    print("=" * 60)
    
    for name, passed in results:
        status = "✅ PASSED" if passed else "❌ FAILED"
        print(f"{status} - {name}")
    
    total = len(results)
    passed = sum(1 for _, p in results if p)
    
    print(f"\nTotal: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 All tests passed! Platform is working correctly.")
        return 0
    else:
        print("\n⚠️  Some tests failed. Check the output above.")
        return 1


if __name__ == "__main__":
    exit(main())
