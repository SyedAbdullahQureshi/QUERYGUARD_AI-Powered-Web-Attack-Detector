from __future__ import annotations

import numpy as np

from queryguard.ml_detection_engine import MLEngine, fit_and_save_model


def test_ml_engine_detect_returns_expected_shape(tmp_path) -> None:
    model_path = tmp_path / "queryguard_model.pkl"

    X = np.array(
        [
            [120, 12, 3, 3.1, 1, 0, 0, 0, 0, 0],
            [95, 8, 2, 2.8, 1, 0, 0, 0, 0, 0],
            [75, 4, 0, 2.2, 0, 0, 0, 0, 0, 0],
            [68, 3, 0, 2.0, 0, 0, 0, 0, 0, 0],
            [130, 14, 4, 3.3, 0, 1, 0, 0, 0, 0],
            [82, 4, 0, 2.1, 0, 0, 0, 0, 0, 0],
        ],
        dtype=float,
    )
    y = np.array([1, 1, 0, 0, 1, 0], dtype=int)

    fit_and_save_model(X, y, model_path)

    engine = MLEngine(model_path=model_path)
    result = engine.detect(np.array([125, 13, 4, 3.2, 1, 0, 0, 0, 0, 0], dtype=float))

    assert set(result.keys()) == {"is_attack", "confidence", "raw_scores"}
    assert isinstance(result["is_attack"], bool)
    assert 0.0 <= result["confidence"] <= 1.0
    assert "0" in result["raw_scores"]
    assert "1" in result["raw_scores"]


def test_ml_engine_raises_if_model_missing(tmp_path) -> None:
    model_path = tmp_path / "missing.pkl"
    engine = MLEngine(model_path=model_path)

    try:
        engine.detect(np.zeros(10))
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        assert True
