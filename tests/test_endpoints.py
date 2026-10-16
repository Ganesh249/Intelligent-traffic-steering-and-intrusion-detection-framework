import pytest

from tsids.endpoints import Endpoint


def make(**kw):
    args = dict(id="e", kind="ids", rate=10.0, queue_limit=3, bucket_s=1.0)
    args.update(kw)
    return Endpoint(**args)


def test_service_time_and_fifo_queueing():
    e = make()
    s1, f1 = e.admit(0.0, 10.0)      # 1 s of work
    s2, f2 = e.admit(0.0, 10.0)      # waits for the first
    assert (s1, f1) == (0.0, 1.0) and (s2, f2) == (1.0, 2.0)
    assert e.queue_len(0.5) == 2 and e.load(0.5) == pytest.approx(2 / 3)


def test_queue_drains_over_time():
    e = make()
    e.admit(0.0, 10.0); e.admit(0.0, 10.0)
    assert e.queue_len(1.5) == 1
    assert e.queue_len(2.5) == 0


def test_drops_when_buffer_full():
    e = make(queue_limit=2)
    assert e.admit(0.0, 100.0) is not None
    assert e.admit(0.0, 100.0) is not None
    assert e.admit(0.0, 100.0) is None
    assert e.dropped == 1 and e.processed == 2
    assert e.admit(1000.0, 1.0) is not None        # recovers after draining


def test_busy_time_is_split_across_buckets():
    e = make(rate=1.0, bucket_s=1.0)
    e.admit(0.5, 2.0)                               # busy 0.5 .. 2.5
    assert e.busy_by_bucket[0] == pytest.approx(0.5)
    assert e.busy_by_bucket[1] == pytest.approx(1.0)
    assert e.busy_by_bucket[2] == pytest.approx(0.5)
    assert e.busy_fraction(1) == 1.0


def test_reset_clears_state():
    e = make()
    e.admit(0.0, 5.0)
    e.reset()
    assert e.processed == 0 and e.queue_len(0.0) == 0 and not e.busy_by_bucket
