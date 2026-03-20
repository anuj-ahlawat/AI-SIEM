#!/usr/bin/env python3
"""
ML Model Training Script - CICIDS2017 Dataset
Trains the Isolation Forest anomaly detection model using the CICIDS2017 dataset
"""

import os
import sys
import pandas as pd
import numpy as np
import pickle
import logging
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from datetime import datetime
import warnings

warnings.filterwarnings('ignore')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('training.log')
    ]
)
logger = logging.getLogger(__name__)

# Paths
PROJECT_ROOT = Path(__file__).parent
DATASET_PATH = PROJECT_ROOT / 'datasets' / 'cicids2017'
MODEL_PATH = PROJECT_ROOT / 'backend' / 'ml_models'

# Ensure model directory exists
MODEL_PATH.mkdir(parents=True, exist_ok=True)
logger.info(f"Project root: {PROJECT_ROOT}")
logger.info(f"Dataset path: {DATASET_PATH}")
logger.info(f"Model path: {MODEL_PATH}")


class MLModelTrainer:
    """Train ML models using CICIDS2017 dataset"""
    
    def __init__(self):
        self.scaler = StandardScaler()
        self.iso_forest = None
        self.feature_names = [
            'Source IP', 'Source Port', 'Destination IP', 'Destination Port',
            'Protocol', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean'
        ]
        self.data_collected = []
    
    def load_cicids2017_files(self):
        """Load all CICIDS2017 CSV files"""
        logger.info(f"Loading CICIDS2017 dataset from {DATASET_PATH}")
        
        if not DATASET_PATH.exists():
            logger.error(f"Dataset path does not exist: {DATASET_PATH}")
            return None
        
        all_files = list(DATASET_PATH.glob('*.csv'))
        logger.info(f"Found {len(all_files)} CSV files")
        
        if not all_files:
            logger.error("No CSV files found in dataset directory")
            return None
        
        dataframes = []
        
        for file_path in all_files:
            try:
                logger.info(f"Loading {file_path.name}...")
                df = pd.read_csv(file_path)
                logger.info(f"  Loaded {len(df)} records from {file_path.name}")
                dataframes.append(df)
            except Exception as e:
                logger.error(f"Error loading {file_path.name}: {e}")
                continue
        
        if not dataframes:
            logger.error("Failed to load any files")
            return None
        
        # Combine all dataframes
        combined_df = pd.concat(dataframes, ignore_index=True)
        logger.info(f"Total records combined: {len(combined_df)}")
        
        return combined_df
    
    def preprocess_data(self, df):
        """Preprocess CICIDS2017 data"""
        logger.info("Preprocessing data...")
        
        # Handle label column (might be named differently)
        label_columns = ['Label', ' Label', 'label']
        label_col = None
        for col in label_columns:
            if col in df.columns:
                label_col = col
                break
        
        if label_col:
            logger.info(f"Found label column: {label_col}")
            # Identify normal vs attack traffic
            df['is_attack'] = (df[label_col] != 'BENIGN').astype(int)
        else:
            logger.warning("No label column found")
            df['is_attack'] = 0
        
        # Select numerical features
        numerical_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        logger.info(f"Found {len(numerical_cols)} numerical features")
        
        # Remove infinity and NaN values
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.dropna()
        
        logger.info(f"Records after cleaning: {len(df)}")
        
        return df, numerical_cols
    
    def extract_features(self, df, numerical_cols):
        """Extract features for ML model"""
        logger.info("Extracting features...")
        
        # Use top numerical features
        selected_features = numerical_cols[:16] if len(numerical_cols) >= 16 else numerical_cols
        
        logger.info(f"Using {len(selected_features)} features for training")
        logger.info(f"Features: {selected_features}")
        
        X = df[selected_features].values
        y = df['is_attack'].values if 'is_attack' in df.columns else np.zeros(len(df))
        
        return X, y, selected_features
    
    def train_isolation_forest(self, X, y):
        """Train Isolation Forest model"""
        logger.info("Training Isolation Forest...")
        logger.info(f"Training data shape: {X.shape}")
        logger.info(f"Attack samples: {np.sum(y)}, Normal samples: {len(y) - np.sum(y)}")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train model
        self.iso_forest = IsolationForest(
            contamination=0.1,  # 10% contamination for realistic datasets
            random_state=42,
            n_estimators=200,
            max_samples='auto',
            n_jobs=-1
        )
        
        predictions = self.iso_forest.fit_predict(X_scaled)
        
        # Evaluate
        anomalies_detected = np.sum(predictions == -1)
        logger.info(f"Anomalies detected: {anomalies_detected} ({100*anomalies_detected/len(predictions):.2f}%)")
        
        # Check correlation with actual labels
        if np.sum(y) > 0:
            accuracy = np.sum((predictions == -1) == (y == 1)) / len(y)
            logger.info(f"Detection accuracy: {100*accuracy:.2f}%")
        
        return self.iso_forest, X_scaled
    
    def save_model(self, selected_features):
        """Save trained model and scaler"""
        logger.info("Saving model...")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Save Isolation Forest
        iso_model_path = MODEL_PATH / f'isolation_forest_{timestamp}.pkl'
        with open(iso_model_path, 'wb') as f:
            pickle.dump(self.iso_forest, f)
        logger.info(f"Saved Isolation Forest to {iso_model_path}")
        
        # Save StandardScaler
        scaler_path = MODEL_PATH / f'scaler_{timestamp}.pkl'
        with open(scaler_path, 'wb') as f:
            pickle.dump(self.scaler, f)
        logger.info(f"Saved StandardScaler to {scaler_path}")
        
        # Save feature names
        features_path = MODEL_PATH / f'features_{timestamp}.pkl'
        with open(features_path, 'wb') as f:
            pickle.dump(selected_features, f)
        logger.info(f"Saved feature names to {features_path}")
        
        # Save metadata
        metadata = {
            'trained_at': timestamp,
            'dataset': 'CICIDS2017',
            'model_type': 'IsolationForest',
            'contamination': 0.1,
            'n_estimators': 200,
            'num_features': len(selected_features),
            'features': list(selected_features)
        }
        
        metadata_path = MODEL_PATH / f'metadata_{timestamp}.txt'
        with open(metadata_path, 'w') as f:
            for key, value in metadata.items():
                f.write(f"{key}: {value}\n")
        logger.info(f"Saved metadata to {metadata_path}")
        
        # Create symlinks to latest models for easy access
        self._create_latest_symlinks(iso_model_path, scaler_path, features_path, metadata_path)
        
        return iso_model_path, scaler_path, features_path, metadata_path
    
    def _create_latest_symlinks(self, iso_path, scaler_path, features_path, metadata_path):
        """Create symlinks to latest models"""
        try:
            # Remove old symlinks if they exist
            for symlink in [
                MODEL_PATH / 'isolation_forest_latest.pkl',
                MODEL_PATH / 'scaler_latest.pkl',
                MODEL_PATH / 'features_latest.pkl',
                MODEL_PATH / 'metadata_latest.txt'
            ]:
                if symlink.exists() or symlink.is_symlink():
                    symlink.unlink()
            
            # Create new symlinks
            os.symlink(iso_path.name, MODEL_PATH / 'isolation_forest_latest.pkl')
            os.symlink(scaler_path.name, MODEL_PATH / 'scaler_latest.pkl')
            os.symlink(features_path.name, MODEL_PATH / 'features_latest.pkl')
            os.symlink(metadata_path.name, MODEL_PATH / 'metadata_latest.txt')
            
            logger.info("Created symlinks to latest models")
        except Exception as e:
            logger.warning(f"Could not create symlinks: {e}")
    
    def train(self):
        """Execute full training pipeline"""
        logger.info("=" * 80)
        logger.info("CICIDS2017 ML Model Training")
        logger.info("=" * 80)
        
        # Load data
        df = self.load_cicids2017_files()
        if df is None or len(df) == 0:
            logger.error("Failed to load dataset")
            return False
        
        # Preprocess
        df, numerical_cols = self.preprocess_data(df)
        if len(df) == 0:
            logger.error("No data after preprocessing")
            return False
        
        # Extract features
        X, y, selected_features = self.extract_features(df, numerical_cols)
        
        # Train model
        self.train_isolation_forest(X, y)
        
        # Save model
        self.save_model(selected_features)
        
        logger.info("=" * 80)
        logger.info("Training completed successfully!")
        logger.info("=" * 80)
        
        return True


def main():
    """Main entry point"""
    trainer = MLModelTrainer()
    success = trainer.train()
    
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
