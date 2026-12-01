"""Interrupted CERT runs resume from a checkpoint and give the same result as an uninterrupted run."""
from pathlib import Path

import pytest

from cybertrace.cert_eval import evaluate

DATA = Path(__file__).resolve().parent / "fixtures/synthetic/cert_small"


class Crash(Exception):
    pass


def _strip(r):
    return {k: v for k, v in r.items() if k != "seconds"}


@pytest.mark.parametrize("crash_after", [1, 3, 6])
def test_resume_gives_identical_results(tmp_path, crash_after):
    clean = evaluate(DATA, DATA / "answers", "4.2")
    ckpt = tmp_path / "run.ckpt"
    saves = []

    def crash_on_save(msg):
        if msg.startswith("checkpoint saved"):
            saves.append(msg)
            if len(saves) == crash_after:
                raise Crash(msg)

    with pytest.raises(Crash):
        evaluate(DATA, DATA / "answers", "4.2", checkpoint=ckpt, checkpoint_every=2000, progress=crash_on_save)
    assert ckpt.exists()
    msgs = []
    resumed = evaluate(DATA, DATA / "answers", "4.2", checkpoint=ckpt, checkpoint_every=2000, progress=msgs.append)
    assert msgs[0].startswith("resuming from checkpoint")
    assert _strip(resumed) == _strip(clean)


def test_checkpoint_from_another_run_is_refused(tmp_path):
    ckpt = tmp_path / "run.ckpt"

    def stop(msg):
        if msg.startswith("checkpoint saved"):
            raise Crash

    with pytest.raises(Crash):
        evaluate(DATA, DATA / "answers", "4.2", checkpoint=ckpt, progress=stop)
    with pytest.raises(ValueError):
        evaluate(DATA, DATA / "answers", "4.2", skip=("http.csv",), checkpoint=ckpt)
