#!/usr/bin/env python3
"""
Level-1 ML Integrity & Auto-Rollback Manager for Karamazov NGFW (karamazov-ml).

Manages active.karamazovml, previous.karamazovml, and factory-default.karamazovml using
atomic temp-file + os.replace writes, SHA-256 verification before promotion,
shadow-canary gating, and < 1s circuit-breaker rollback on false-positive spikes.
"""

from __future__ import annotations

import math
from pathlib import Path
import time
from typing import Iterable, Sequence

from train_karamazov_ml import (
    _atomic_write_bytes,
    _validate_vectors,
    read_verified_model,
    build_factory_default,
    load_and_verify_karamazovml,
    score_gbdt,
    score_iforest,
)

# None means every zone: a model that floods any network with false positives is rolled back.
# Pass zone names to limit the circuit breaker to the networks that matter most on your site.
PROTECTED_ROLLBACK_ZONES: tuple[str, ...] | None = None


class ModelManager:
    """Manages active/previous/factory-default .karamazovml models and auto-rollback."""

    def __init__(
        self,
        model_dir: str | Path,
        fp_baseline_rate: float = 2.0,
        fp_spike_mult: float = 3.0,
        fp_hard_cap_per_min: int = 50,
        protected_zones: Iterable[str] | None = PROTECTED_ROLLBACK_ZONES,
    ) -> None:
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.fp_baseline_rate = float(fp_baseline_rate)
        self.fp_spike_mult = float(fp_spike_mult)
        self.fp_hard_cap_per_min = int(fp_hard_cap_per_min)
        self.protected_zones: frozenset[str] | None = (
            None if protected_zones is None else frozenset(str(z).strip().upper() for z in protected_zones)
        )

        self.active_path = self.model_dir / "active.karamazovml"
        self.previous_path = self.model_dir / "previous.karamazovml"
        self.factory_default_path = self.model_dir / "factory-default.karamazovml"

        self.rollback_history: list[dict] = []
        self.ensure_initialized()

    def ensure_initialized(self) -> None:
        """Ensure factory-default.karamazovml and active.karamazovml exist and are valid."""
        if not self.factory_default_path.exists():
            build_factory_default(self.factory_default_path)
        else:
            load_and_verify_karamazovml(self.factory_default_path)

        try:
            self.get_active_model()
        except (ValueError, OSError):
            self.rollback("previous")

    def _atomic_copy_verified(self, src: Path, dst: Path) -> str:
        info, data = read_verified_model(src)
        _atomic_write_bytes(dst, data)
        return str(info["sha256_hex"])

    def get_active_model(self) -> dict:
        """Load and verify the active model."""
        return load_and_verify_karamazovml(self.active_path)

    def promote_candidate(
        self,
        candidate_path: str | Path,
        shadow_benign_vectors: Sequence[Sequence[float]],
        shadow_malicious_vectors: Sequence[Sequence[float]],
        mode: str = "gbdt",
        score_threshold: float = 0.5,
        iforest_benign_vectors: Sequence[Sequence[float]] | None = None,
        iforest_anomalous_vectors: Sequence[Sequence[float]] | None = None,
    ) -> dict:
        """
        Verify candidate SHA-256 and shadow-canary FP/recall gates before promoting.

        Rejects tampered or degraded models by raising ValueError without modifying
        active.karamazovml or previous.karamazovml.
        """
        model, verified = read_verified_model(candidate_path)
        if not 0.0 < score_threshold <= 1.0:
            raise ValueError("Expected score threshold in (0, 1]")
        shadow_benign_vectors = _validate_vectors(shadow_benign_vectors, "shadow_benign")
        shadow_malicious_vectors = _validate_vectors(shadow_malicious_vectors, "shadow_malicious")
        if (iforest_benign_vectors is None) != (iforest_anomalous_vectors is None):
            raise ValueError("Both iForest shadow sets are required together")

        if mode == "gbdt":
            scorer = score_gbdt
        elif mode == "iforest":
            scorer = score_iforest
        elif mode == "both":
            scorer = lambda m, v: max(score_gbdt(m, v), score_iforest(m, v))
        else:
            raise ValueError(f"Unsupported shadow-canary mode: {mode}")

        benign_fps = sum(1 for v in shadow_benign_vectors if scorer(model, v) >= score_threshold)
        malicious_hits = sum(
            1 for v in shadow_malicious_vectors if scorer(model, v) >= score_threshold
        )

        benign_fp_rate = benign_fps / float(len(shadow_benign_vectors))
        malicious_recall = malicious_hits / float(len(shadow_malicious_vectors))

        if benign_fp_rate >= 0.05:
            raise ValueError(
                f"Shadow-canary rejected candidate: benign FP rate {benign_fp_rate:.3f} >= 0.05"
            )
        if malicious_recall < 0.80:
            raise ValueError(
                f"Shadow-canary rejected candidate: malicious recall {malicious_recall:.3f} < 0.80"
            )

        if iforest_benign_vectors is not None and iforest_anomalous_vectors is not None:
            iforest_benign_vectors = _validate_vectors(iforest_benign_vectors, "iforest_benign")
            iforest_anomalous_vectors = _validate_vectors(iforest_anomalous_vectors, "iforest_anomalous")
            if_fp = sum(
                1 for v in iforest_benign_vectors if score_iforest(model, v) >= score_threshold
            ) / float(len(iforest_benign_vectors))
            if_rec = sum(
                1 for v in iforest_anomalous_vectors if score_iforest(model, v) >= score_threshold
            ) / float(len(iforest_anomalous_vectors))
            if if_fp >= 0.05:
                raise ValueError(
                    f"Shadow-canary rejected candidate: iForest FP rate {if_fp:.3f} >= 0.05"
                )
            if if_rec < 0.80:
                raise ValueError(
                    f"Shadow-canary rejected candidate: iForest recall {if_rec:.3f} < 0.80"
                )

        if self.active_path.exists():
            try:
                self._atomic_copy_verified(self.active_path, self.previous_path)
            except ValueError:
                pass

        _atomic_write_bytes(self.active_path, verified)
        return {
            "promoted": True,
            "sha256": model["sha256_hex"],
            "benign_fp_rate": benign_fp_rate,
            "malicious_recall": malicious_recall,
        }

    def rollback(self, target: str = "previous") -> dict:
        """
        Atomically roll back active.karamazovml to previous.karamazovml or factory-default.karamazovml.

        When target == "previous" and previous.karamazovml is absent or fails SHA-256
        verification, automatically falls back to factory-default.karamazovml.
        """
        t0 = time.monotonic()
        norm_target = target.strip().lower()
        target_used = ""
        active_sha = ""

        if norm_target == "previous":
            if self.previous_path.exists():
                try:
                    previous, data = read_verified_model(self.previous_path)
                except (ValueError, OSError):
                    pass
                else:
                    # Never hide a destination write failure by trying another model.
                    _atomic_write_bytes(self.active_path, data)
                    active_sha = str(previous["sha256_hex"])
                    target_used = "previous"
            if not target_used:
                if not self.factory_default_path.exists():
                    build_factory_default(self.factory_default_path)
                active_sha = self._atomic_copy_verified(
                    self.factory_default_path, self.active_path
                )
                target_used = "factory-default"
        elif norm_target in ("factory-default", "factory_default", "default"):
            if not self.factory_default_path.exists():
                build_factory_default(self.factory_default_path)
            active_sha = self._atomic_copy_verified(
                self.factory_default_path, self.active_path
            )
            target_used = "factory-default"
        else:
            raise ValueError(f"Unsupported rollback target: {target}")

        duration_ms = (time.monotonic() - t0) * 1000.0
        event = {
            "rolled_back": True,
            "target_requested": target,
            "target_used": target_used,
            "active_sha256": active_sha,
            "duration_ms": duration_ms,
            "timestamp": time.time(),
        }
        self.rollback_history.append(event)
        return event

    def record_window_metrics(
        self,
        zone: str,
        alerts_per_min: float,
        confirmed_fp_rate: float,
    ) -> dict:
        """
        Evaluate telemetry window on a zone and trigger < 1s circuit-breaker rollback
        when a protected zone (default: any) breaches the FP hard cap or > 3x baseline multiplier.
        """
        zone_norm = zone.strip().upper()
        alerts_val = float(alerts_per_min)
        fp_val = float(confirmed_fp_rate)

        if not (math.isfinite(alerts_val) and math.isfinite(fp_val)):
            return {
                "rollback_triggered": False,
                "zone": zone_norm,
                "reason": "non_finite_metrics_ignored",
                "timestamp": time.time(),
            }

        fp_spike_limit = self.fp_baseline_rate * self.fp_spike_mult
        reasons: list[str] = []
        if self.protected_zones is None or zone_norm in self.protected_zones:
            if alerts_val > float(self.fp_hard_cap_per_min):
                reasons.append(
                    f"alerts_per_min={alerts_val:.2f}>{self.fp_hard_cap_per_min}"
                )
            if fp_val > fp_spike_limit:
                reasons.append(
                    f"confirmed_fp_rate={fp_val:.2f}>{fp_spike_limit:.2f}"
                )

        if reasons:
            rb = self.rollback(target="previous")
            return {
                "rollback_triggered": True,
                "zone": zone_norm,
                "reason": "; ".join(reasons),
                "alerts_per_min": alerts_val,
                "confirmed_fp_rate": fp_val,
                "target_used": rb["target_used"],
                "active_sha256": rb["active_sha256"],
                "duration_ms": rb["duration_ms"],
                "timestamp": rb["timestamp"],
            }

        return {
            "rollback_triggered": False,
            "zone": zone_norm,
            "alerts_per_min": alerts_val,
            "confirmed_fp_rate": fp_val,
            "timestamp": time.time(),
        }
