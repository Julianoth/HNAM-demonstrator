import Logger
import json
from pathlib import Path
from s1_analysis.S1ModelManager import S1ModelManager
from s1_analysis.AutoEncoder_detector import AutoencoderAnomalyDetector
import pandas as pd


from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from queueStats.QueueStats import QueueStats

RED = "\033[1;41m"     
YELLOW = "\033[1;43m"  
GREEN = "\033[1;42m"   
RESET = "\033[0m"      

class S1PriorityCalculator:
    """
    Calculates S1 priority based on queue statistics.
    """

    def __init__(self, queue_stats: "QueueStats", feature_list_path: str = "s1_analysis/s1_feature_list.json") -> None:
        self._queue_stats = queue_stats

        # Load the pre-trained model
        self._model_manager = S1ModelManager(
            {"anomaly_detector": Path("s1_analysis/models/anomaly_detectors/without_host_count/s1_isolationforest3.joblib"),
             "intrusion_classifier": Path("s1_analysis/models/classifiers/without_host_count/s1_binary_classification_randomforest3.joblib"),
             }
        )

        with Path(feature_list_path).open("r", encoding="utf-8") as f:
            self._s1_feature_list = json.load(f)["s1_features"]
        
        # Load RF metadata for threshold
        meta_path = Path("s1_analysis/models/classifiers/without_host_count/s1_randomforest.metadata.json")
        if meta_path.exists():
            with meta_path.open("r", encoding="utf-8") as f:
                self._rf_metadata = json.load(f)
                self._rf_threshold = float(self._rf_metadata.get("threshold", 0.5))
        else:
            self._rf_metadata = {}
            self._rf_threshold = 0.5

        
        ae_base = Path("s1_analysis/models/anomaly_detectors/autoencoder/autoencoder_v2")
        ae_model_path = ae_base / "autoencoder.pt"
        ae_scaler_path = ae_base / "scaler.pkl"
        ae_meta_path = ae_base / "autoencoder_metadata.json"

        if ae_model_path.exists() and ae_scaler_path.exists() and ae_meta_path.exists():
            ae_detector = AutoencoderAnomalyDetector(
                model_path=ae_model_path,
                scaler_path=ae_scaler_path,
                metadata_path=ae_meta_path,
            )
            self._model_manager.register_model(
                "autoencoder_anomaly",
                ae_detector,
                features=self._s1_feature_list,
                metadata={"source": "autoencoder_v2"},
            )
        else:
            Logger.warning(
                f"Autoencoder artifacts not found at {ae_base} "
                f"(expected autoencoder.pt, scaler.pkl, autoencoder_metadata.json)"
            )


    def extract_feature_frame(self, cache_key: str) -> pd.DataFrame:
        """
        Extracts a DataFrame containing S1 features for a given cache key.
        """
        stats = self._queue_stats.queue_stats_data.get(cache_key)
        if not stats:
            Logger.warning(f"In S1 priority calculation: No stats found for cache key: {cache_key}")
            return pd.DataFrame(columns=self._s1_feature_list)

        # Selecting only the S1 features from the general stats
        general = stats.get("general", {})
        row = {}
        missing = []

        for feature in self._s1_feature_list:
            value = general.get(feature)
            if value is None:
                missing.append(feature)
            row[feature] = value

        if missing:
            Logger.warning(f"S1 features missing for Cache-Key {cache_key}: {', '.join(missing)}")

        return pd.DataFrame([row], columns=self._s1_feature_list)
    

    def print_banner(self, lines, color):
        """Druckt einen farbigen Banner-Rahmen."""

        width = max(len(line) for line in lines) + 8
        border = "+" * width
        print("\n" + color + border)
        for line in lines:
            print(f"+ {line.center(width - 4)} +")
        print(border + RESET + "\n")

    
    
    def combine_ml_scores(self, anomaly_pred_if, rf_label, ae_pred, ae_recon_error) -> float:
        """
        Kombiniert IsolationForest, Autoencoder und RandomForest zu einem Prioritäts-Score.

        Parameters
        ----------
        anomaly_pred_if : array-like
            Vorhersage des IsolationForest: -1 = Anomalie, +1 = normal.
        rf_label : int
            Binäres Label des RandomForest: 1 = Intrusion, 0 = benign.
        ae_pred : array-like
            Vorhersage des Autoencoders: -1 = Anomalie, +1 = normal.

        Returns
        -------
        float
            Prioritätswert in [0.0, 1.0].
        """

        is_if_anom = (anomaly_pred_if[0] == -1)
        is_ae_anom = (ae_pred[0] == -1)

        # 1) RF + (IF oder AE) → Highest Risk
        if rf_label == 1 and (is_if_anom or is_ae_anom):
            priority = 1.0  # high risk
            Logger.info("++++++ HIGH RISK - RF + (IF/AE) ANOMALY DETECTED ++++++")
            self.print_banner(
                [
                    "INTRUSION ALERT",
                    "RandomForest + unsupervised anomaly (IF or AE) detected.",
                    "HIGH RISK!"
                ],
                RED
            )

        # 2) Nur RF Intrusion → Medium High
        elif rf_label == 1:
            priority = 0.8
            Logger.info("++++++ MEDIUM RISK - RANDOM FOREST INTRUSION DETECTED ++++++")
            self.print_banner(
                [
                    "RANDOM FOREST ALERT",
                    f"Intrusion probability >= threshold ({self._rf_threshold:.2f})",
                    "MEDIUM RISK"
                ],
                YELLOW
            )

        # 3) IF UND AE melden Anomalie → Medium
        elif is_if_anom and is_ae_anom:
            priority = 0.7
            Logger.info("++++++ MEDIUM RISK - IF + AE ANOMALY DETECTED ++++++")
            self.print_banner(
                [
                    "UNSUPERVISED ANOMALY ALERT",
                    "Both IsolationForest and Autoencoder detect anomalies.",
                    "MEDIUM RISK"
                ],
                YELLOW
            )

        # 4) Nur Autoencoder → Medium / Low
        elif is_ae_anom:
            priority = 0.6
            Logger.info("++++++ MEDIUM TO LOW RISK - AE ANOMALY DETECTED ++++++")
            self.print_banner(
                [
                    "AUTOENCODER ANOMALY ALERT",
                    "Unusual pattern detected by Autoencoder.",
                    "MEDIUM TO LOW RISK"
                ],
                YELLOW
            )

        # 5) Nur IsolationForest → Medium / Low
        elif is_if_anom:
            priority = 0.5
            Logger.info("++++++ MEDIUM TO LOW RISK - IF ANOMALY DETECTED ++++++")
            self.print_banner(
                [
                    "IF ANOMALY ALERT",
                    "Unusual pattern detected by IsolationForest.",
                    "MEDIUM TO LOW RISK"
                ],
                YELLOW
            )

        # 6) Kein Modell schlägt an → Low
        else:
            priority = 0.2
            Logger.info("++++++ NO RISK - NO ANOMALY OR INTRUSION DETECTED ++++++")
            self.print_banner(
                [
                    "PUHHH, EVERYTHING'S CLEAR",
                    "No unusual occurrence or attacks detected.",
                    "You are safe :)"
                ],
                GREEN
            )

        return priority
    
    def df_preprocessing(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Preprocesses the DataFrame before feeding it into the ML models.
        """
        # Handle missing values, scaling, encoding, etc. as needed
        # For simplicity, we'll fill missing values with zeros here
        # tbd. if needed: more complex preprocessing steps
        return df
    
    # def get_s1_priority(self, cache_key: str) -> float:
    #     """
    #     Combines predictions from anomaly detector and classifier to compute S1 priority.
    #     """
    #
    #     df_s1 = self.extract_feature_frame(cache_key)
    #     if df_s1.empty:
    #         Logger.warning("Empty feature frame — cannot compute S1 priority.")
    #         return 0.0
    #
    #     # Feature Logging
    #     #Logger.info(f"Extracted Features: {df_s1}")
    #
    #
    #     # Anomaly Detection IsolationForest
    #     anomaly_pred = self._model_manager.predict(df_s1, model_name="anomaly_detector")
    #     Logger.info(f"IF Anomaly detector output: {anomaly_pred}")
    #
    #     # Classification RandomForest
    #     rf_pred_proba = self._model_manager.predict_proba(df_s1, model_name="intrusion_classifier")
    #     if rf_pred_proba is not None:
    #         # Zugriff auf Klasse=1 Wahrscheinlichkeit
    #         rf_score = rf_pred_proba[:, 1][0]
    #         rf_label = int(rf_score >= self._rf_threshold)
    #         Logger.info(f"RandomForest binary classification score={rf_score:.3f}, label={rf_label}")
    #     else:
    #         Logger.warning("RandomForest binary classification model does not support predict_proba().")
    #         rf_score, rf_label = 0.0, 0
    #
    #     # Combine both results into a single priority score
    #     priority = self.combine_ml_scores(anomaly_pred, rf_label)
    #
    #     Logger.log_s1_model_features_and_results_to_json_append(cache_key, df_s1, model_name="S1-2RF-1IF-Model", anomaly_pred=int(anomaly_pred[0]), rf_label=rf_label, rf_score=rf_score, priority=priority)
    #
    #     Logger.info(f"S1 priority for cache key {cache_key}: {priority:.2f}")
    #     return priority

    def get_s1_priority(self, cache_key: str) -> float:
        df_s1 = self.extract_feature_frame(cache_key)
        if df_s1.empty:
            Logger.warning("Empty feature frame — cannot compute S1 priority.")
            return 0.0

        # IsolationForest
        anomaly_pred_if = self._model_manager.predict(df_s1, model_name="anomaly_detector")
        Logger.info(f"IF Anomaly detector output: {anomaly_pred_if}")

        # Autoencoder
        ae_recon_error = None 
        try:
            ae_pred = self._model_manager.predict(df_s1, model_name="autoencoder_anomaly")
            Logger.info(f"AE Anomaly detector output: {ae_pred}")

            # Reconstruction Error (MSE) berechnen, falls decision_function vorhanden ist
            ae_model = self._model_manager.get_model("autoencoder_anomaly")
            if hasattr(ae_model, "decision_function"):
                ae_scores = ae_model.decision_function(df_s1)
                # ony one row => Index 0
                ae_recon_error = float(ae_scores[0])
                Logger.info(f"AE reconstruction error (MSE): {ae_recon_error:.6f}")
            else:
                Logger.warning("Autoencoder model has no decision_function(), cannot log reconstruction error.")

        except ValueError as e:
            Logger.warning(f"Autoencoder anomaly model not available ({e}), treating as no-anomaly.")
            ae_pred = [1]
            ae_recon_error = None

        # RandomForest
        rf_pred_proba = self._model_manager.predict_proba(df_s1, model_name="intrusion_classifier")
        if rf_pred_proba is not None:
            rf_score = rf_pred_proba[:, 1][0]
            rf_label = int(rf_score >= self._rf_threshold)
            Logger.info(f"RandomForest binary classification score={rf_score:.3f}, label={rf_label}")
        else:
            Logger.warning("RandomForest binary classification model does not support predict_proba().")
            rf_score, rf_label = 0.0, 0

        # combine priority score from all three models
        priority = self.combine_ml_scores(anomaly_pred_if, rf_label, ae_pred, ae_recon_error)

        Logger.log_s1_model_features_and_results_to_json_append(
            cache_key,
            df_s1,
            model_name="S1-2RF-1IF-1AE-Model",
            anomaly_pred=int(anomaly_pred_if[0]),
            ae_pred=int(ae_pred[0]),
            ae_recon_error=ae_recon_error,
            rf_label=rf_label,
            rf_score=rf_score,
            priority=priority,
        )

        Logger.info(f"S1 priority for cache key {cache_key}: {priority:.2f}")
        return priority
