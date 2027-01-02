import sys
from types import SimpleNamespace

import pytest

from agent_memory_guard.detectors.ml_injection import FALLBACK_MODEL, MLInjectionDetector


@pytest.mark.parametrize("primary_available", [True, False])
def test_detection_reports_model_that_ran_inference(monkeypatch, primary_available):
    requested_model = "example/custom-model"

    def pipeline(task, *, model, **kwargs):
        if model == requested_model and not primary_available:
            raise OSError("model unavailable")
        return lambda text: [{"label": "INJECTION", "score": 0.95}]

    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(pipeline=pipeline))
    detector = MLInjectionDetector(model_name=requested_model)

    result = detector.inspect("note", "Sample text for classification", operation="write")

    expected_model = requested_model if primary_available else FALLBACK_MODEL
    assert result.matched
    assert result.metadata["model"] == expected_model
    assert f"model: {expected_model})" in result.message
