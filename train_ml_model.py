#!/usr/bin/env python3
"""
ML Model Training Script - CICIDS2017 Dataset
Trains Isolation Forest anomaly detection model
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

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Paths
PROJECT_ROOT = Path(__file__).parent
DATASET_PATH = PROJECT_ROOT / 'datasets' / 'cicids2017'
MODEL_PATH = PROJECT_ROOT / 'backend' / 'ml_models'
MODEL_PATH.mkdir(parents=True, exist_ok=True)


class CICIDSModelTrainer:
    """Train ML models using CICIDS2017 dataset"""
    
    def __init__(self):
        self.scaler = StandardScaler()
        self.iso_forest = None
        self.model_info = {}
    
    def load_data(self):
        """Load all CICIDS2017 CSV files"""
        logger.info("Loading CICIDS2017 dataset...")
        
        csv_files = list(DATASET_PATH.glob('*.csv'))
        if not csv_files:
            logger.error(f"No CSV files found in {DATASET_PATH}")
            return None
        
        logger.info(f"Found {len(csv_files)} files")
        
        dataframes = []
        total_rows = 0
        
        for file_path in sorted(csv_files):
            try:
                logger.info(f"  Loading {file_path.name}...")
                df = pd.read_csv(file_path, low_memory=False)
                rows = len(df)
                total_rows += rows
                dataframes.append(df)
                logger.info(f"    ✓ Loaded {rows} rows")
            except Exception as e:
                logger.warning(f"    ✗ Error: {e}")
                continue
        
        if not dataframes:
            logger.error("Failed to load any files")
            return None
        
        logger.info(f"Combining {len(dataframes)} files ({total_rows} total rows)...")
        combined_df = pd.concat(dataframes, ignore_index=True)
        logger.info(f"Combined shape: {combined_df.shape}")
        
        return combined_df
    
    def prepare_data(self, df):
        """Prepare and clean data"""
        logger.info("Preparing data...")
        
        # Find label column
        label_col = None
        for col in [' Label', 'Label', 'label']:
            if col in df.columns:
                label_col = col
                break
        
        if label_col:
            logger.info(f"Found label column: '{label_col}'")
            df['is_attack'] = (df[label_col] != 'BENIGN').astype(int)
            attack_count = df['is_attack'].sum()
            normal_count = len(df) - attack_count
            logger.info(f"  Normal: {normal_count}, Attack: {attack_count}")
        else:
            logger.warning("No label column found")
            df['is_attack'] = 0
        
        # Get numeric columns
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        logger.info(f"Found {len(numeric_cols)} numeric features")
        
        # Clean data
        df = df.replace([np.inf, -np.inf], np.nan)
        initial_rows = len(df)
        df = df.dropna()
        dropped = initial_rows - len(df)
        logger.info(f"Dropped {dropped} rows with missing values")
        
        return df, numeric_cols
    
    def train_model(self, X, y):
        """Train Isolation Forest"""
        logger.info("Training Isolation Forest...")
        logger.info(f"  Training data shape: {X.shape}")
        logger.info(f"  Attack samples: {np.sum(y)}")
        logger.info(f"  Normal samples: {len(y) - np.sum(y)}")
        
        # Scale
        logger.info("  Scaling features...")
        X_scaled = self.scaler.fit_transform(X)
        
        # Train
        logger.info("  Fitting Isolation Forest...")
        self.iso_forest = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=200,
            n_jobs=-1
        )
        
        predictions = self.iso_forest.fit_predict(X_scaled)
        anomalies = np.sum(predictions == -1)
        pct = 100 * anomalies / len(predictions)
        logger.info(f"  Anomalies detected: {anomalies} ({pct:.2f}%)")
        
        return X_scaled
    
    def save_models(self, numeric_cols):
        """Save trained models"""
        logger.info("Saving models...")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Save Isolation Forest
        iso_path = MODEL_PATH / f'isolation_forest_{timestamp}.pkl'
        with open(iso_path, 'wb') as f:
            pickle.dump(self.iso_forest, f)
        logger.info(f"  ✓ Saved: {iso_path.name}")
        
        # Save StandardScaler
        scaler_path = MODEL_PATH / f'scaler_{timestamp}.pkl'
        with open(scaler_path, 'wb') as f:
            pickle.dump(self.scaler, f)
        logger.info(f"  ✓ Saved: {scaler_path.name}")
        
        # Save features
        features_path = MODEL_PATH / f'features_{timestamp}.pkl'
        with open(features_path, 'wb') as f:
            pickle.dump(numeric_cols, f)
        logger.info(f"  ✓ Saved: {features_path.name}")
        
        # Save metadata
        metadata_path = MODEL_PATH / f'metadata_{timestamp}.txt'
        with open(metadata_path, 'w') as f:
            f.write(f"Training Date: {timestamp}\n")
            f.write(f"Dataset: CICIDS2017\n")
            f.write(f"Model Type: IsolationForest\n")
            f.write(f"Features: {len(numeric_cols)}\n")
            f.write(f"Contamination: 0.1\n")
            f.write(f"Estimators: 200\n")
        logger.info(f"  ✓ Saved: {metadata_path.name}")
        
        # Create latest symlinks
        self._create_symlinks(iso_path, scaler_path, features_path)
        
        logger.info("✓ Model training complete!")
        return iso_path, scaler_path, features_path, metadata_path
    
    def _create_symlinks(self, iso_path, scaler_path, features_path):
        """Create symlinks to latest models"""
        try:
            symlinks = [
                (MODEL_PATH / 'isolation_forest_latest.pkl', iso_path),
                (MODEL_PATH / 'scaler_latest.pkl', scaler_path),
                (MODEL_PATH / 'features_latest.pkl', features_path),
            ]
            
            for link_path, target_path in symlinks:
                if link_path.exists() or link_path.is_symlink():
                    link_path.unlink()
                os.symlink(target_path.name, link_path)
            
            logger.info("Created 'latest' symlinks")
        except Exception as e:
            logger.warning(f"Could not create symlinks: {e}")
    
    def run(self):
        """Execute full training pipeline"""
        logger.info("=" * 80)
        logger.info("CICIDS2017 ML Model Training Pipeline")
        logger.info("=" * 80)
        
        # Load
        df = self.load_data()
        if df is None:
            logger.error("Failed to load data")
            return False
        
        # Prepare
        df, numeric_cols = self.prepare_data(df)
        if len(df) == 0:
            logger.error("No data after preparation")
            return False
        
        # Extract features
        logger.info(f"Using top {min(20, len(numeric_cols))} features...")
        X = df[numeric_cols[:min(20, len(numeric_cols))]].values
        y = df['is_attack'].values
        
        # Train
        self.train_model(X, y)
        
        # Save
        self.save_models(numeric_cols[:min(20, len(numeric_cols))])
        
        logger.info("=" * 80)
        logger.info("✓ Training completed successfully!")
        logger.info("=" * 80)
        
        return True


def main():
    trainer = CICIDSModelTrainer()
    success = trainer.run()
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
