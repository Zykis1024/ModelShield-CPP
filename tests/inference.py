"""CLI checks and optional integration with the pinned, local Qwen model."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cli, case, *paths = sys.argv[1:]


def invoke(*args, error=None):
    result = subprocess.run([cli, *args], text=True, capture_output=True, timeout=90)
    if error:
        assert result.returncode == 1 and result.stderr.strip() == error, result
        assert all(json.loads(line)["event"] == "ready" for line in result.stdout.splitlines())
        return
    assert result.returncode == 0, result
    ready, *rows = map(json.loads, result.stdout.splitlines())
    assert ready["event"] == "ready" and ready["load_ms"] > 0
    assert ready["parameters"] > 0 and ready["trained_context"] >= ready["ctx"]
    for i, row in enumerate(rows):
        assert row["event"] == "completion" and row["index"] == i
        assert row["initial_kv_position"] == -1
        assert row["ctx_capacity"] >= ready["ctx"]
        assert 0 < row["microbatch_capacity"] <= row["batch_capacity"]
        assert row["prefill_calls"] == 1 + (row["prompt_tokens"] - 1) // row["batch_capacity"]
        assert row["decode_calls"] == row["generated_tokens"] - int(row["finish_reason"] == "length")
        assert row["final_kv_position"] == row["prompt_tokens"] + row["decode_calls"] - 1
        assert row["prompt_tokens"] + ready["max_tokens"] <= ready["ctx"]
        assert 0 < row["generated_tokens"] <= ready["max_tokens"] and row["text"]
        assert 0 < row["prefill_ms"] <= row["first_token_ms"] <= row["total_ms"]
        assert (row["tokens_per_second"] is None) == (row["generated_tokens"] < 2)
    return ready, rows


if case == "invalid":
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "missing.gguf"
        for flag, value in [("--batch", "31"), ("--batch", "2049"), ("--ctx", "63"), ("--threads", "0"), ("--max-tokens", "3x"),
                            ("--loader", "other"), ("--repeat", "101")]:
            invoke(path, "--prompt", "x", flag, value, error="invalid_options")
        invoke(path, "--turn", "alone", error="missing_value")
        for loader in ["handle", "path"]:
            for p in (path, tmp):
                invoke(p, "--prompt", "x", "--loader", loader, error="invalid_model_file")
        path.write_bytes(b"not a model")
        for loader in ["handle", "path"]:
            invoke(path, "--prompt", "x", "--loader", loader, error="model_load_failed")
elif case == "isolation":
    a, b = "Write one paragraph about how rain forms.", "请只回答一个数字，二加二等于几？"
    reference = None
    for loader in ("path", "handle"):
        info, rows = invoke(*paths, "--loader", loader, "--threads", "1", "--max-tokens", "16",
                            "--prompt", a, "--prompt", b, "--prompt", a)
        assert info["loader"] == loader and len(rows) == 3
        answers = [(r["text"], r["generated_tokens"], r["finish_reason"]) for r in rows]
        assert answers[0] == answers[2] and answers[1] != answers[0]
        assert answers[0][1:] == (16, "length") and answers[1][2] == "stop"
        assert reference is None or answers == reference
        reference = answers
elif case == "context":
    _, rows = invoke(*paths, "--system", "Reply briefly.", "--turn", "Hello", "Hi",
                     "--prompt", " hello" * 550, "--max-tokens", "1", "--repeat", "2")
    assert len(rows) == 2 and all(r["prompt_tokens"] > 512 for r in rows)
    assert rows[0]["text"] == rows[1]["text"]
    invoke(*paths, "--ctx", "128", "--prompt", " hello" * 150, error="context_overflow")
else:
    raise ValueError(case)
