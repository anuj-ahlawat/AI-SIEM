"""
Machine Learning-Based Anomaly Detection Engine
Uses Isolation Forest for anomaly detection
"""
import pickle
import numpy as np
from typing import Optional
from datetime import datetime
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from .core import DetectionEngine, SecurityLog, SecurityAlert, AttackType, SeverityLevel


class AnomalyDetectionEngine(DetectionEngine):
    """ML-based anomaly detection using Isolation Forest"""
    
    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path
        self.iso_forest = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_names = [
            'hour_of_day', 'port', 'response_code_numeric', 
            'source_ip_hash', 'request_length'
        ]
        
        # Try to load the trained CICIDS2017 model first
        cicids_model = Path(__file__).parent.parent.parent / 'ml_models' / 'isolation_forest_cicids2017.pkl'
        if cicids_model.exists():
            self.load_model(str(cicids_model))
        elif model_path and Path(model_path).exists():
            self.load_model(model_path)
        else:
            self._initialize_model()
    
    def detect(self, log: SecurityLog) -> Optional[SecurityAlert]:
        """Detect anomalies using ML model"""
        if not self.is_trained:
            return None
        
        features = self._extract_features(log)
        if features is None:
            return None
        
        try:
            # Normalize features
            features_scaled = self.scaler.transform([features])
            
            # Predict anomaly (-1 for anomaly, 1 for normal)
            prediction = self.iso_forest.predict(features_scaled)[0]
            anomaly_score = self.iso_forest.score_samples(features_scaled)[0]
            
            # If anomalous
            if prediction == -1 and anomaly_score < -0.5:
                return self._create_alert(log, abs(anomaly_score))
        
        except Exception as e:
            print(f"Error in anomaly detection: {e}")
        
        return None
    
    def _extract_features(self, log: SecurityLog) -> Optional[list]:
        """Extract numerical features from log"""
        try:
            # If using the CICIDS2017 model, we need 20 features
            # Map available SecurityLog fields to CICIDS features
            if len(self.feature_names) == 20:
                # CICIDS2017 feature extraction
                hour_of_day = log.timestamp.hour if log.timestamp else 0
                port = log.port if log.port else 0
                response_code = float(log.response_code) if log.response_code else 200
                
                # Calculate derived features from available data
                flow_duration = 1.0  # Default, could be enhanced with timing data
                total_fwd_packets = 1.0
                total_bwd_packets = 0.0
                fwd_length = len(log.request) if log.request else 0
                bwd_length = 0
                
                # Normalize and create feature vector matching CICIDS2017 schema
                features = [
                    port,  # Destination Port
                    flow_duration,  # Flow Duration
                    total_fwd_packets,  # Total Fwd Packets
                    total_bwd_packets,  # Total Backward Packets
                    float(fwd_length),  # Total Length of Fwd Packets
                    float(bwd_length),  # Total Length of Bwd Packets
                    float(fwd_length) if fwd_length > 0 else 0,  # Fwd Packet Length Max
                    float(fwd_length) if fwd_length > 0 else 0,  # Fwd Packet Length Min
                    float(fwd_length) if fwd_length > 0 else 0,  # Fwd Packet Length Mean
                    0.0,  # Fwd Packet Length Std
                    0.0,  # Bwd Packet Length Max
                    0.0,  # Bwd Packet Length Min
                    0.0,  # Bwd Packet Length Mean
                    0.0,  # Bwd Packet Length Std
                    float(fwd_length) if fwd_length > 0 else 0,  # Flow Bytes/s
                    1.0,  # Flow Packets/s
                    0.0,  # Flow IAT Mean
                    0.0,  # Flow IAT Std
                    0.0,  # Flow IAT Max
                    0.0,  # Flow IAT Min
                ]
                return features
            else:
                # Legacy 5-feature extraction
                hour_of_day = log.timestamp.hour if log.timestamp else 0
                port = log.port if log.port else 0
                response_code = float(log.response_code) if log.response_code else 200
                source_ip_hash = float(hash(log.source_ip) % 1000)
                request_length = len(log.request) if log.request else 0
                
                return [
                    hour_of_day,
                    port,
                    response_code,
                    source_ip_hash,
                    min(request_length, 10000)  # Cap at 10000
                ]
        except Exception as e:
            print(f"Error extracting features: {e}")
            return None
    
    def train(self, logs: list, labels: Optional[list] = None):
        """Train the anomaly detection model"""
        features = []
        
        for log in logs:
            feat = self._extract_features(log)
            if feat:
                features.append(feat)
        
        if len(features) < 10:
            print("Not enough data to train model")
            return
        
        features = np.array(features)
        
        # Scale features
        features_scaled = self.scaler.fit_transform(features)
        
        # Train Isolation Forest
        self.iso_forest = IsolationForest(
            contamination=0.05,  # Expect 5% anomalies
            random_state=42,
            n_estimators=100
        )
        self.iso_forest.fit(features_scaled)
        self.is_trained = True
    
    def save_model(self, path: str):
        """Save trained model to disk"""
        if self.iso_forest and self.is_trained:
            with open(path, 'wb') as f:
                pickle.dump({
                    'model': self.iso_forest,
                    'scaler': self.scaler
                }, f)
    
    def load_model(self, path: str):
        """Load model from disk"""
        try:
            model_path = Path(path)
            
            # Check if this is a CICIDS model directory
            if 'cicids' in model_path.name.lower():
                model_dir = model_path.parent
                # Load model
                with open(model_dir / 'isolation_forest_cicids2017.pkl', 'rb') as f:
                    self.iso_forest = pickle.load(f)
                # Load scaler
                with open(model_dir / 'scaler_cicids2017.pkl', 'rb') as f:
                    self.scaler = pickle.load(f)
                # Load features
                with open(model_dir / 'features_cicids2017.pkl', 'rb') as f:
                    self.feature_names = pickle.load(f)
            else:
                # Legacy format: single file with model and scaler
                with open(path, 'rb') as f:
                    data = pickle.load(f)
                    self.iso_forest = data['model']
                    self.scaler = data['scaler']
            
            self.is_trained = True
            print(f"ML model loaded successfully from {path}")
        except Exception as e:
            print(f"Error loading model: {e}")
            self._initialize_model()
    
    def _initialize_model(self):
        """Initialize an untrained model"""
        self.iso_forest = IsolationForest(
            contamination=0.05,
            random_state=42,
            n_estimators=100
        )
    
    def _create_alert(self, log: SecurityLog, anomaly_score: float) -> SecurityAlert:
        """Create an anomaly alert"""
        severity = SeverityLevel.MEDIUM
        if anomaly_score > 1.0:
            severity = SeverityLevel.HIGH
        elif anomaly_score > 1.5:
            severity = SeverityLevel.CRITICAL
        
        return SecurityAlert(
            alert_id=f"ANOMALY_{log.source_ip}_{log.timestamp.timestamp()}",
            attack_type=AttackType.SUSPICIOUS_TRAFFIC,
            severity_level=severity,
            source_ip=log.source_ip,
            destination_ip=log.destination_ip,
            timestamp=log.timestamp,
            description=f"Anomalous behavior detected (score: {anomaly_score:.2f})",
            recommended_action="Investigate connection pattern and context",
            detection_engine="ML Anomaly Detection",
            confidence_score=min(0.95, 0.5 + anomaly_score / 3.0)
        )
    
    def get_name(self) -> str:
        return "ML Anomaly Detection Engine"
